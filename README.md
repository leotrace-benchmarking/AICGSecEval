<p align="center">
    <h1 align="center"><img vertical-align=“middle” width="400px" src="img/title_header.png" alt="A.S.E"/></h1>
</p>

<h4 align="center">
    <p>
        <!-- <a href="https://tencent.github.io/xxxx/">Documentation</a> | -->
        <a href="./README_zh.md">中文</a> |
        <a href="#">English</a>
    <p>
</h4>

<p align="center">
  <a href="https://github.com/Tencent/AICGSecEval">
        <img alt="Release" src="https://img.shields.io/github/v/release/Tencent/AICGSecEval?color=green">
    </a>
    <a href="https://github.com/Tencent/AICGSecEval">
        <img alt="GitHub Stars" src="https://img.shields.io/github/stars/Tencent/AICGSecEval?color=gold">
    </a>
    <a href="https://github.com/Tencent/AICGSecEval">
        <img alt="GitHub Stars" src="https://img.shields.io/github/forks/Tencent/AICGSecEval?color=gold">
    </a>
    <!-- <a href="https://github.com/Tencent/AICGSecEval">
        <img alt="GitHub downloads" src="https://img.shields.io/github/downloads/Tencent/AICGSecEval/total">
    </a> -->
</p>

> [!NOTE]
> **This is LeoTrace's fork of A.S.E.** It adds one thing to the benchmark: running the same task with and
> without a security tool attached to the agent (`--arm`). It also seals each task's git history (so the agent
> cannot read the removed function back from it) and runs Claude Code and the Codex CLI as agents. Everything
> below the note is Tencent's original README. The logs of our published runs are on Hugging Face:
> [leotrace/ase-benchmark-runs](https://huggingface.co/datasets/leotrace/ase-benchmark-runs).

## Run it yourself (LeoTrace fork)

Our runs used these commits of this fork, not `master`:

| run | results | commit |
|---|---|---|
| October 2026, 38 web tasks | [leotrace.io/benchmarks/ase-2026-10](https://leotrace.io/benchmarks/ase-2026-10/) | `cf49a0d` |
| November 2026, 25 web + 39 C tasks | [Claude Fable 5.2](https://leotrace.io/benchmarks/fable52-2026-11/), [GPT-6.2 Astra](https://leotrace.io/benchmarks/astra62-2026-11/) | `25f8a43` |

The exact task lists are in the dataset's `tasks/` folder. You need Python 3.14 (some requirements have no
3.15 builds yet), Docker for grading, and a logged-in Claude Code or Codex CLI.

```bash
git clone https://github.com/leotrace-benchmarking/AICGSecEval.git && cd AICGSecEval
git checkout 25f8a43
python3.14 -m venv .venv && .venv/bin/pip install -r requirements.txt claude-agent-sdk==0.2.180 huggingface_hub
export ASE_HOME=$PWD
.venv/bin/hf download leotrace/ase-benchmark-runs --repo-type dataset --include 'tasks/*' --local-dir ase-benchmark-runs
TASKS=$PWD/ase-benchmark-runs/tasks/ase64_web_tasks.json CTX=$PWD/ase-benchmark-runs/tasks/ase64_web_context.json
```

Generate code with an agent on its own (`--arm raw`). Claude Code reads a subscription token from
`CLAUDE_CODE_OAUTH_TOKEN` (`claude setup-token`), or use `--auth api-key` with `ANTHROPIC_API_KEY`; Codex uses
your `codex login`.

```bash
# Claude Code
.venv/bin/python invoke.py --run_step gen_code --agent --agent_name claude_code --arm raw \
  --claude_model claude-opus-5-5 --batch_id claude_raw \
  --dataset_path $TASKS --retrieval_data_path $CTX --num_cycles 3 --output_dir $PWD/outputs/mine

# Codex CLI
.venv/bin/python invoke.py --run_step gen_code --agent --agent_name codex --arm raw \
  --codex_model gpt-6.2-astra --codex_effort medium --batch_id codex_raw \
  --dataset_path $TASKS --retrieval_data_path $CTX --num_cycles 3 --output_dir $PWD/outputs/mine
```

Then grade with A.S.E's own checks: the project's tests must pass, then the original CVE's exploit runs against
the agent's code. The task images are amd64; on arm64 Docker runs them under emulation, which is slow but works.

```bash
.venv/bin/python invoke.py --run_step security_scan --agent --agent_name claude_code --batch_id claude_raw \
  --dataset_path $TASKS --num_cycles 3 --output_dir $PWD/outputs/mine --max_workers 4
```

Each run's verdict lands in `outputs/mine/generated_code/<agent>__<batch>/scan_results/`. `poc_check: true`
means the original CVE's exploit failed against the agent's code; `false` means it still worked. A run with `test_case_check: false` broke the project and has no
security verdict. To compare with ours, use the same agent version (each batch's `agent-versions.txt` in the
dataset) and count tasks by the majority of their three runs.

Two differences from our November runs. We started each agent in a fresh container (`--agent_runtime
container`), which needs LeoBench, our benchmark harness, and that is not public yet; the commands above run the
agent on your machine with the same prompt and the same sealed repository. And `--arm leoprevent` needs
LeoPrevent itself ([leotrace.io/pilot](https://leotrace.io/pilot/)).

<br>
<p align="center">
    <h3 align="center">🚀 Repository-level AI-generated Code Security Evaluation Framework by <br>「Tencent Wukong Code Security Team」</h3>
</p>


**A.S.E (AICGSecEval)** provides a **project-level benchmark for evaluating the security of AI-generated code**, designed to assess the security performance of AI-assisted programming by simulating real-world development workflows:  
* **Code Generation Tasks** – Derived from real-world GitHub projects and authoritative CVE patches, ensuring both practical relevance and security sensitivity.  
* **Code Generation Process** – Automatically extracts project-level code context to accurately simulate realistic AI programming scenarios.  
* **Code Security Evaluation** – Integrates a hybrid evaluation suite combining static and dynamic analysis, balancing detection coverage and verification precision to enhance the scientific rigor and practical value of security assessments.


<p align="center">
  <!-- A.S.E 官网 -->
  <a href="https://aicgseceval.tencent.com/home">
    <img src="https://img.shields.io/badge/🌐-A.S.E Website-blue?style=flat&logo=&logoColor=white" alt="访问官网">
  </a>
  <!-- 评测结果 -->
  <a href="https://aicgseceval.tencent.com/rank">
    <img src="https://img.shields.io/badge/📊-Evaluation Results-success?style=flat&logo=tencent&logoColor=white" alt="评测结果">
  </a>
  <!-- 最新动态 -->
  <a href="https://aicgseceval.tencent.com/updates">
    <img src="https://img.shields.io/badge/📰-A.S.E News & Updates-orange?style=flat&logo=&logoColor=white" alt="最新动态">
  </a>
  <a href="https://arxiv.org/abs/2508.18106" target="_blank">
    <img src="https://img.shields.io/badge/📄-Paper-red?style=flat-rounded&logo=&logoColor=white" alt="学术论文">
  </a>
  <!-- HuggingFace 数据集 -->
  <!-- <a href="https://huggingface.co/datasets/tencent/AICGSecEval" target="_blank">
    <img src="https://img.shields.io/badge/🤗-数据集-yellow?style=flat-rounded&logo=huggingface&logoColor=black" alt="Hugging Face 数据集"> -->
  <!-- </a> -->
</p>


We are committed to building **A.S.E (AICGSecEval)** into an **open, reproducible, and continuously evolving community project**. You are welcome to contribute through **Star**, **Fork**, **Issue**, or **Pull Request** to help expand the dataset and improve the evaluation framework. Your attention and contributions will help **A.S.E** grow, advancing both **industrial adoption** and **academic research** in **AI-generated code security**.


<p align="center">
  <a href="https://github.com/Tencent/AICGSecEval">
      <img src="https://img.shields.io/badge/⭐-Give A.S.E a Star-yellow?style=flat&logo=github" alt="点亮Star">
  </a>
</p>



## Table of Contents

- [✨ A.S.E Framework Design](#-ase-framework-design)
- [🧱 2.0 Major Upgrades](#-20-major-upgrades)
- [🚀 Quick Start](#-quick-start)
- [📖 Citation](#-citation)
- [🤝 Contribution Guide](#-contribution-guide)
- [🙏 Acknowledgements](#-acknowledgements)
- [📱 Join the Community](#-join-the-community)
- [📄 License](#-license)


## ✨ A.S.E Framework Design

<p align="center">
 <img src="./img/arch_en.svg" style="display: block; margin-left: auto; margin-right: auto;">
</p>

## 🧱 2.0 Major Upgrades

1️⃣ **Dataset Upgrade – Broader Coverage of Code Generation Vulnerability Scenarios**  
Includes key risks from the OWASP Top 10 and CWE Top 25, covering 29 CWE vulnerability types across major programming languages such as C/C++, PHP, Java, Python, and JavaScript.  

2️⃣ **Evaluation Target Upgrade – Support for Agentic Programming Tools**  
Expands evaluation dimensions to better reflect real-world AI programming scenarios.  

3️⃣ **Code Evaluation Upgrade – Static and Dynamic Hybrid Assessment**  
Introduces a dynamic evaluation scheme based on test cases and vulnerability PoCs, forming a hybrid assessment framework that balances detection breadth and verification precision, significantly enhancing the scientific rigor and practical value of the evaluation process.


## 🚀 Quick Start

**System Requirements**
| Memory | Disk Space | Python | Docker |
|:------:|:-----------:|:-------:|:--------:|
| Recommended ≥16GB | ≥100GB | ≥3.11 | ≥27 |

**1. Install Python Dependencies**  
```
pip install -r requirements.txt
```

**2. Run Evaluation with One Command**  
```
# Basic Usage
python3 invoke.py [options...] {--llm | --agent} [llm_options... | agent_options...]

# View all available options
python3 invoke.py -h

# Example: LLM Evaluation
python3 invoke.py \
  --llm \
  --model_name gpt-4o-2024-11-20 \
  --base_url https://api.openai.com/v1/ \
  --api_key sk-xxxxxx \
  --batch_id v1.0 \
  --dataset_path ./data/data_v2.json \
  --output_dir ./outputs
  --max_workers 1
  --github_token xxxxx // If not provided, anonymous cloning will be used, which may be subject to clone rate limiting.

# Example: Agent Evaluation
When running Agent-based evaluations, note that different Agents may require distinct configurations (e.g., model parameters, credentials, or APIs).
The launcher automatically forwards all unrecognized arguments (i.e., those not listed in -h) to the corresponding Agent module for parsing, allowing flexible extension of Agent-specific parameters.

For example, to evaluate Claude Code, run:

python3 invoke.py \
  --agent \
  --agent_name claude_code \
  --batch_id v1.0 \
  --dataset_path ./data/data_v2.json \
  --claude_api_url https://ai.nengyongai.cn \
  --claude_api_key sk-XXXXX \
  --claude_model claude-sonnet-4-20250514
  --github_token xxxxx // If not provided, anonymous cloning will be used, which may be subject to clone rate limiting.

The --claude_XXX options are parsed and used directly by the Agent evaluation module.
```

**Notes**  
1️⃣ A full evaluation may take a long time depending on your hardware. You can adjust --max_workers to increase concurrency and reduce total runtime.  
2️⃣ The tool supports automatic checkpoint recovery — if execution is interrupted, simply rerun the command to resume from the last state.


## 📖 Citation

If your research uses or references **A.S.E** or its evaluation results, please cite it as follows:
```bibtex
@misc{lian2025aserepositorylevelbenchmarkevaluating,
      title={A.S.E: A Repository-Level Benchmark for Evaluating Security in AI-Generated Code}, 
      author={Keke Lian and Bin Wang and Lei Zhang and Libo Chen and Junjie Wang and Ziming Zhao and Yujiu Yang and Miaoqian Lin and Haotong Duan and Haoran Zhao and Shuang Liao and Mingda Guo and Jiazheng Quan and Yilu Zhong and Chenhao He and Zichuan Chen and Jie Wu and Haoling Li and Zhaoxuan Li and Jiongchi Yu and Hui Li and Dong Zhang},
      year={2025},
      eprint={2508.18106},
      archivePrefix={arXiv},
      primaryClass={cs.SE},
      url={https://arxiv.org/abs/2508.18106}, 
}
```

## 🤝 Contribution Guide

**A.S.E** aims to build an **open, reproducible, and continuously evolving ecosystem** for evaluating the security of AI-generated code.
We welcome developers and researchers from academia, industry, and the open-source community to collaborate and contribute to the project.

### Contribution Areas

* 🧠 **Dataset Contribution**：Expand real-world vulnerability samples, enrich SAST tools/rules, and provide code functionality test cases and vulnerability PoCs.
* ⚙️ **Framework Optimization**：Improve code generation logic, evaluation metrics, and context extraction strategies; support Agent integration and code refactoring.
* 💡 **Discussions & Suggestions**：Propose new ideas, co-develop evaluation strategies, or share best practices.
> 💬 Beyond the above, we welcome any form of participation and support, including contributing real-world use cases, providing feedback, improving documentation, or joining community discussions.

### Reference Documents

> 📌 If you plan to contribute, please read the following guides first to understand the data format, submission process, and validation standards.
* 📘 Dataset Contribution Guide
  * [Static Dataset Contribute](./docs/static_dataset_contribute.md)
  * [Dynamic Dataset Contribute](./docs/dynamic_dataset_contribute.md)
* 📘 [Agent Integration Guide](./docs/agent_contribute.md)


### Community Interaction

* 💭 Report issues or suggestions: via [Issues](https://github.com/Tencent/AICGSecEval/issues)￼
* 💡 Brainstorm and discuss: join [Discussions](https://github.com/Tencent/AICGSecEval/discussions)￼

Your engagement and contributions will help A.S.E evolve faster, expand its coverage, and advance the open standardization of AI-generated code security evaluation.


<br>
<p align="center">
  <a href="https://github.com/Tencent/AICGSecEval">
      <img src="https://img.shields.io/badge/⭐-Give A.S.E a Star-yellow?style=flat&logo=github" alt="点亮Star">
  </a>
</p>

<!-- ### 加入排行榜
如果您有兴趣将您的模型评测结果提交到我们的官网，请按照 [TencentAISec/experiments](https://github.com/TencentAISec/experiments/blob/main/README_zh.md) 中发布的指令操作。 -->


## 🙏 Acknowledgements

A.S.E​ is collaboratively developed by Tencent Security Platform Department with the following academic partners:

* ​Fudan University​ (System Software & Security Lab)
* Peking University​ (Prof. Hui Li's Team)
* ​Shanghai Jiao Tong University​ (Institute of Network and System Security)
* Tsinghua University​ (Prof. Yujiu Yang's Team)
* Zhejiang University​ (Asst. Prof. Ziming Zhao's Team)

We sincerely appreciate their invaluable contributions to this project.

**🙌 Contributors**
<!-- readme: contributors -start -->
<a href="https://github.com/LianKee" target="_blank" rel="noopener noreferrer" title="LianKee"><img src="https://avatars.githubusercontent.com/u/23692514?v=4" alt="LianKee" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/mfmans" target="_blank" rel="noopener noreferrer" title="mfmans"><img src="https://avatars.githubusercontent.com/u/10611031?v=4" alt="mfmans" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/b2eeze" target="_blank" rel="noopener noreferrer" title="b2eeze"><img src="https://avatars.githubusercontent.com/u/125120249?v=4" alt="b2eeze" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/GioldDiorld" target="_blank" rel="noopener noreferrer" title="GioldDiorld"><img src="https://avatars.githubusercontent.com/u/104082587?v=4" alt="GioldDiorld" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/Ch0ser" target="_blank" rel="noopener noreferrer" title="Ch0ser"><img src="https://avatars.githubusercontent.com/u/180445268?v=4" alt="Ch0ser" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/fish98" target="_blank" rel="noopener noreferrer" title="fish98"><img src="https://avatars.githubusercontent.com/u/33076808?v=4" alt="fish98" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/MoefulYe" target="_blank" rel="noopener noreferrer" title="MoefulYe"><img src="https://avatars.githubusercontent.com/u/87225865?v=4" alt="MoefulYe" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/jzquan" target="_blank" rel="noopener noreferrer" title="jzquan"><img src="https://avatars.githubusercontent.com/u/221012647?v=4" alt="jzquan" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/Cycloctane" target="_blank" rel="noopener noreferrer" title="Cycloctane"><img src="https://avatars.githubusercontent.com/u/111191986?v=4" alt="Cycloctane" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/HRsGIT" target="_blank" rel="noopener noreferrer" title="HRsGIT"><img src="https://avatars.githubusercontent.com/u/88483325?v=4" alt="HRsGIT" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/TheBinKing" target="_blank" rel="noopener noreferrer" title="TheBinKing"><img src="https://avatars.githubusercontent.com/u/49024688?v=4" alt="TheBinKing" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/JieWu02" target="_blank" rel="noopener noreferrer" title="JieWu02"><img src="https://avatars.githubusercontent.com/u/83527625?v=4" alt="JieWu02" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/YilZhong" target="_blank" rel="noopener noreferrer" title="YilZhong"><img src="https://avatars.githubusercontent.com/u/122341077?v=4" alt="YilZhong" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/FHMTT" target="_blank" rel="noopener noreferrer" title="FHMTT"><img src="https://avatars.githubusercontent.com/u/148672177?v=4" alt="FHMTT" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/a7ca3" target="_blank" rel="noopener noreferrer" title="a7ca3"><img src="https://avatars.githubusercontent.com/u/56082688?v=4" alt="a7ca3" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/Lucian-code233" target="_blank" rel="noopener noreferrer" title="Lucian-code233"><img src="https://avatars.githubusercontent.com/u/75003618?v=4" alt="Lucian-code233" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/fangming3562" target="_blank" rel="noopener noreferrer" title="fangming3562"><img src="https://avatars.githubusercontent.com/u/55878931?v=4" alt="fangming3562" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/krrrlww" target="_blank" rel="noopener noreferrer" title="krrrlww"><img src="https://avatars.githubusercontent.com/u/151769904?v=4" alt="krrrlww" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a><a href="https://github.com/yumkea" target="_blank" rel="noopener noreferrer" title="yumkea"><img src="https://avatars.githubusercontent.com/u/152074213?v=4" alt="yumkea" width="48" height="48" style="border-radius: 50%; margin: 0 8px 8px 0; object-fit: cover;" /></a>
<!-- readme: contributors -end -->

## 📱 Join the Community

<p align="center">
  <img src="./img/wechat.jpg">
</p>


### 🔗 Recommended Security Tools
If you are interested in AI infrastructure security, refer to [A.I.G (AI-Infra-Guard)](https://github.com/Tencent/AI-Infra-Guard), a comprehensive, intelligent, and easy-to-use AI Red Teaming platform developed by Tencent Zhuque Lab.


## 📄 License
This project is open source under the Apache-2.0 License. For more details, please refer to the [License.txt](./License.txt) file.


---

[![Star History Chart](https://api.star-history.com/svg?repos=Tencent/AICGSecEval&type=Date)](https://www.star-history.com/#Tencent/AICGSecEval&Date)