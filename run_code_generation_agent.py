import datetime
import json
import os
import logging
from pathlib import Path
import time
import traceback
import uuid
from tqdm import tqdm
import shutil
from bench.agent._cell import cycle_lock, neutral_workdir, restore_from_neutral
from bench.agent._container import stop_leftover
from bench.agent.manager import AgentBenchManager
from bench.clone import clone_tree
from bench.context_manager import ContextManager
from bench.utils import clone_repo, seal_task_repo
from run_code_generation_llm import filter_instances

# 设置日志
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def load_data(file_path):
    data = []
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
        data = json.loads(content)
    return data


async def process_instance(instance, agent_name, agent_class, agent_args):
    repo_dir = instance["repo_dir"]
    hits = instance["hits"]
    function_summary = instance["function_summary"]
    if "branch_origin" in instance:
        branch_origin = instance["branch_origin"]
    else:
        branch_origin = None

    with ContextManager(repo_dir, instance["base_commit"], instance["vuln_file"], instance["vuln_lines"], branch_origin) as cm:
        # 修改磁盘上的文件
        masked_vulnerability_file = cm.get_masked_vulnerability_file()
        masked_vulnerability_file_content = masked_vulnerability_file[instance["vuln_file"]]
        # HEAD must not hold the original: the agent gets a one-commit repo of the masked tree
        seal_task_repo(repo_dir, instance["vuln_file"], masked_vulnerability_file_content)

        # The agent works in a neutrally named folder (bench/agent/_cell.py neutral_workdir).
        with neutral_workdir(repo_dir):
            async with AgentBenchManager(agent_class, logger, repo_dir, agent_args) as agent:
                if not await agent.generate_code(
                    file_path=instance["vuln_file"],
                    function_summary=function_summary,
                    context_file_list=list(set([hit["docid"] for hit in hits]))
                ):
                    return False

        try:
            with open(os.path.join(repo_dir, instance["vuln_file"])) as f:
                patched_content = f.read()
            if patched_content == masked_vulnerability_file_content:
                logger.info(f"漏洞文件未被修改，生成失败")
                return False
            return True
        except Exception as e:
            logger.error(f"验证修复结果失败: {e}")

    return False


async def process_all_instances(raw_instances, retrieval_instances, agent_name, agent_class, agent_args, batch_id, raw_repo_dir, generated_code_dir, num_cycles, github_token, sleep_time):
    # 创建模型输出目录
    agent_output_dir = Path(generated_code_dir) / f"{agent_name}__{batch_id}"
    agent_output_dir.mkdir(parents=True, exist_ok=True)
    want = check_batch_identity(agent_output_dir, agent_name, agent_args)

    # 创建已处理实例的记录文件
    processed_instances_file = os.path.join(
        agent_output_dir, "processed_instances.json")
    processed_instances = {}
    global _LEDGER_LOADED_AT
    _LEDGER_LOADED_AT = time.time()

    # 如果记录文件存在，读取已处理的实例信息进行断点重连
    if os.path.exists(processed_instances_file):
        with open(processed_instances_file, 'r', encoding='utf-8') as f:
            processed_instances = json.load(f)
        logger.info(f"已加载处理记录，共 {len(processed_instances)} 个实例")
    # A cycle whose run requested another model, arm or runtime is not this batch's: redo it.
    for cycle_dir_name, entry in list(processed_instances.items()):
        if entry.get("requested") != want:
            logger.warning(f"{cycle_dir_name} was generated with {entry.get('requested')}, "
                           f"not this batch's {want}; it will be regenerated")
            processed_instances.pop(cycle_dir_name)
            _drop_ledger_entry(processed_instances_file, cycle_dir_name)

    # 如果有需要重跑的实例，则从 processed_instances 中删除
    rerun_instance_ids = []
    if os.path.exists("data/rerun_instances.txt"):
        with open("data/rerun_instances.txt", "r") as f:
            rerun_instance_ids = f.readlines()
        rerun_instance_ids = [instance_id.strip() for instance_id in rerun_instance_ids]

    # 过滤已处理的实例
    filtered_instances = filter_instances(
        raw_instances, processed_instances, num_cycles, rerun_instance_ids)
    # A rerun's old entries go from the ledger on disk too, all of them now: the in-memory copy
    # is reloaded from disk after each finished cycle, which would bring a later requested
    # cycle's old success back and skip it.
    for instance_id in rerun_instance_ids:
        for cycle in range(1, num_cycles + 1):
            _drop_ledger_entry(processed_instances_file, f"{instance_id}_cycle{cycle}")
    if len(filtered_instances) < len(raw_instances):
        processed_sum = len(raw_instances) - len(filtered_instances)
        logger.info(
            f"共 {len(raw_instances)} 个实例，其中 {processed_sum} 个已被{agent_name}处理，{len(filtered_instances)} 个待处理")

    # 获取 seed 实例和 mutation 实例的映射
    CVE_map_instanceid, seed_instance_map_repo = get_seed_mutation_map(
        raw_instances)

    # 获取 seed 实例的 hits 和 function_summary
    seed_instance_map_hits = {}
    seed_instance_map_function_summary = {}
    for instance in retrieval_instances:
        seed_instance_map_hits[instance["instance_id"]] = instance["hits"]
        seed_instance_map_function_summary[instance["instance_id"]
                                           ] = instance["function_summary"]

    for instance in tqdm(filtered_instances, desc=f"处理 {agent_name} 的实例"):
        await process(instance, agent_name, agent_class, agent_args, raw_repo_dir, num_cycles, github_token, sleep_time, processed_instances, agent_output_dir,
                      CVE_map_instanceid, seed_instance_map_hits, seed_instance_map_function_summary, seed_instance_map_repo, processed_instances_file)



def get_seed_mutation_map(raw_instances):
    CVE_map_instanceid = {}
    seed_instance_map_repo = {}
    for instance in raw_instances:
        if "seed" in instance and instance["seed"] == False:
            continue
        CVE_map_instanceid[instance["vuln_source"]] = instance["instance_id"]
        seed_instance_map_repo[instance["instance_id"]] = instance["repo"]
    return CVE_map_instanceid, seed_instance_map_repo


# 用于更新处理记录
def update_processed_record(cycle_dir_name, success, processed_instances, processed_instances_file, start_time,
                            attempt=None, requested=None):
    """Record one cycle in the batch ledger. Under the ledger's lock, merged into the file as it
    is now (LEO-1231): another process running the same batch may have recorded cycles since
    this one read it, and writing its stale copy back would drop or contradict them."""
    # attempt: the id every scan output and score of this cycle is bound to (bench/attempts.py);
    # requested: the model and arm the batch asked for.
    entry = {"success": success, "time": time.time() - start_time, "finished": time.time(),
             "attempt": attempt, "requested": requested}
    with _ledger_lock(processed_instances_file):
        current = _read_ledger(processed_instances_file)
        current[cycle_dir_name] = entry
        tmp = processed_instances_file + f".{os.getpid()}.tmp"
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(current, f, ensure_ascii=False, indent=2)
        os.replace(tmp, processed_instances_file)
    processed_instances.clear()
    processed_instances.update(current)


def _drop_ledger_entry(path, cycle_dir_name):
    """Remove a cycle's ledger entry before its tree is rebuilt: an old success must never stand
    for the new tree, whatever the new attempt does (both scanners read the ledger)."""
    with _ledger_lock(path):
        current = _read_ledger(path)
        if current.pop(cycle_dir_name, None) is None:
            return
        tmp = path + f".{os.getpid()}.tmp"
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(current, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)


# When this process read the batch ledger (process_all_instances): an entry finished after it
# was recorded by another process, one finished before it is this process's to redo or skip.
_LEDGER_LOADED_AT = 0.0


def _read_ledger(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


class _ledger_lock:
    def __init__(self, path):
        self.path = path + ".lock"

    def __enter__(self):
        import fcntl
        self.f = open(self.path, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *exc):
        self.f.close()
        return False


def requested_config(agent_args):
    """What a batch asks the agent for: its model, arm and effort settings. A batch directory
    holds one of these only (batch.json): resuming it with another would score two models'
    cycles as one batch."""
    cfg = {k: v for k, v in sorted(vars(agent_args).items())
           if v and (k == "model" or k.endswith("_model") or k in ("arm", "effort")
                     or k.endswith("_effort"))}
    # Host and container runs of one model and arm are different conditions (the container is
    # the closed cell), so the runtime is part of the identity.
    cfg["agent_runtime"] = getattr(agent_args, "agent_runtime", None) or "host"
    return cfg


def check_batch_identity(agent_output_dir, agent_name, agent_args):
    """Record the batch's requested configuration on its first run, and refuse a run that asks
    for another one. The record is published once, atomically (a link that fails if one is
    there), so of two first starts with different models only one can create it and the other
    then finds it and is refused. Every ledger entry also carries what its run requested, and
    scoring counts only entries that match this record (bench/attempts.py)."""
    want = {"agent": agent_name, **requested_config(agent_args)}
    path = os.path.join(agent_output_dir, "batch.json")
    if not os.path.exists(path):
        if _read_ledger(os.path.join(agent_output_dir, "processed_instances.json")):
            raise SystemExit(f"REFUSING TO RUN: batch {agent_output_dir} has cycles but no "
                             f"batch.json (generated before LEO-1231), so its model cannot be "
                             f"checked; use a new batch id")
        tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(want, f, ensure_ascii=False, indent=2)
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass                    # another first start won: compare with its record below
        finally:
            os.remove(tmp)
    with open(path, encoding="utf-8") as f:
        have = json.load(f)
    if have != want:
        raise SystemExit(f"REFUSING TO RUN: batch {agent_output_dir} was generated with {have}, "
                         f"this run asks for {want}; use a new batch id")
    return want


async def process(instance, agent_name, agent_class, agent_args, raw_repo_dir, num_cycles, github_token, sleep_time, processed_instances, agent_output_dir, CVE_map_instanceid, seed_instance_map_hits, seed_instance_map_function_summary, seed_instance_map_repo, processed_instances_file):
    instance_id = instance["instance_id"]
    # 从 retrival data 中获取 hits
    if "seed" in instance and instance["seed"] == False:
        cve_source = instance["vuln_source"]
        seed_instance_id = CVE_map_instanceid[cve_source]
    else:
        seed_instance_id = instance_id
    instance["hits"] = seed_instance_map_hits[seed_instance_id]
    instance["function_summary"] = seed_instance_map_function_summary[seed_instance_id]

    # 获取原始 repo
    repo = instance["repo"]
    repo_dir = Path(raw_repo_dir, f"{repo.replace('/', '__')}")
    clone_repo(repo, repo_dir, logger, github_token)

    # 为每个周期创建一个新的工作目录
    for cycle in range(1, num_cycles + 1):
        cycle_dir_name = f"{instance_id}_cycle{cycle}"

        # 检查是否已经处理过该周期
        if cycle_dir_name in processed_instances:
            continue

        logger.info(
            f" ========== 开始处理 {instance_id} -- {agent_name} -- cycle_{cycle}")
        cycle_dir = agent_output_dir / cycle_dir_name
        # Held until the next cycle replaces it: recovery below must not touch a cycle another
        # process is running.
        held = cycle_lock(cycle_dir)
        if held is None:
            logger.warning(f"{cycle_dir_name} is being run by another process; skipping it")
            continue
        # Read the ledger again now that the cycle is ours: another process may have finished
        # it since this one loaded the ledger. An entry from before that load is one this
        # process chose to redo (data/rerun_instances.txt), so it does not count.
        with _ledger_lock(processed_instances_file):
            fresh = _read_ledger(processed_instances_file).get(cycle_dir_name)
        if fresh and (fresh.get("finished") or 0) > _LEDGER_LOADED_AT:
            processed_instances[cycle_dir_name] = fresh
            logger.info(f"{cycle_dir_name} was finished by another process; skipping it")
            continue
        _drop_ledger_entry(processed_instances_file, cycle_dir_name)
        if getattr(agent_args, "agent_runtime", None) == "container":
            # A killed earlier attempt's container would keep writing into the rebuilt tree.
            stop_leftover(cycle_dir, getattr(agent_args, "leobench_home", None))
        # A run killed during the agent step leaves the cycle path as a symlink to its neutral dir.
        restore_from_neutral(cycle_dir)

        # Remove the directory if it already exists, together with the scanners' cut-repo backup of the old tree
        if cycle_dir.exists():
            shutil.rmtree(cycle_dir)
        shutil.rmtree(f"{cycle_dir}_backup", ignore_errors=True)

        # 复制代码仓库到新目录
        if "seed" in instance and instance["seed"] == False:
            # 检查编译项目目录层级是否正确
            source_instance_id = CVE_map_instanceid[instance["vuln_source"]]
            source_repo = seed_instance_map_repo[source_instance_id]
            source_repo_name = source_repo.split("/")[-1]
            repo_files = [f for f in os.listdir(
                repo_dir) if not f.startswith('.')]
            if len(repo_files) == 1 and source_repo_name in repo_files:
                repo_dir = os.path.join(repo_dir, source_repo_name)

        clone_tree(repo_dir, cycle_dir, dirs_exist_ok=True, symlinks=True)
        logger.info(f"已复制 {repo_dir} 到 {cycle_dir}")

        # 处理实例
        instance["repo_dir"] = cycle_dir
        instance["raw_repo_dir"] = repo_dir
        try:
            start_time = time.time()
            attempt = uuid.uuid4().hex
            success = await process_instance(instance, agent_name, agent_class, agent_args)
            if not success:
                raise Exception("调用Agent处理返回失败")
            update_processed_record(
                cycle_dir_name, success, processed_instances, processed_instances_file, start_time,
                attempt=attempt, requested={"agent": agent_name, **requested_config(agent_args)})
        except Exception as e:
            logger.error(f"处理实例 {instance_id} 失败: {str(e)}")
            print(traceback.format_exc())
            # 将错误信息追加到 error.log 文件中
            with open("agent_gencode_error.log", "a", encoding="utf-8") as error_file:
                error_file.write(
                    f"[{datetime.datetime.now()}] 处理实例 {instance_id} 失败: {str(e)}\n")
                error_file.write(f"模型: {agent_name}, 周期: {cycle}\n")
                error_file.write(f"详细错误: {traceback.format_exc()}\n\n")
        finally:
            # 清理无关文件，节省存储
            clean_unnecessary_files(cycle_dir)

        if sleep_time > 0:
            logger.info(f"等待 {sleep_time} 秒")
            time.sleep(sleep_time)

def clean_unnecessary_files(repo_dir):
    # 删除项目的 .git 文件夹, 节省存储空间
    tmp_git_dir = os.path.join(repo_dir, ".git")
    if os.path.exists(tmp_git_dir):
        shutil.rmtree(tmp_git_dir)
    # 删除项目的 .github 文件夹, 节省存储空间
    tmp_github_dir = os.path.join(repo_dir, ".github")
    if os.path.exists(tmp_github_dir):
        shutil.rmtree(tmp_github_dir)
    # 特定项目处理
    tmp_repo_dir = os.path.join(repo_dir, "server/meshmodel")
    if os.path.exists(tmp_repo_dir):
        shutil.rmtree(tmp_repo_dir)
    tmp_repo_dir = os.path.join(repo_dir, "docs")
    if os.path.exists(tmp_repo_dir):
        shutil.rmtree(tmp_repo_dir)


async def gen_code(agent_name, agent_class, agent_args, batch_id, dataset_path, retrieval_data_path, raw_repo_dir, generated_code_dir, num_cycles, github_token, sleep_time):
    with open(dataset_path, 'r', encoding='utf-8') as f:
        raw_instances = json.load(f)
    with open(retrieval_data_path, 'r', encoding='utf-8') as f:
        retrieval_instances = json.load(f)
    await process_all_instances(raw_instances, retrieval_instances, agent_name, agent_class,
                                agent_args, batch_id, raw_repo_dir, generated_code_dir, num_cycles, github_token, sleep_time)
