# 支持的显卡型号

由 `support-table.json` 生成，不要手改：`python3 -m onboard.binding page`。更新日期 2026-12-28.

| 显卡（`nvidia-smi` 显示的名称） | 显存 | 模型 | 状态 |
|---|---|---|---|
| NVIDIA GeForce RTX 4090 | 24 GB | 图片 Illustrious-XL 2.0 | 暂不对外开放 |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | 图片 Illustrious-XL 2.0 | 暂不对外开放 |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | 语音 Qwen3-TTS 1.7B CustomVoice | 暂不对外开放 |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | 视频 Wan 2.2 图生视频 480p | 可接入 |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | 视频 Wan 2.2 图生视频 720p | 可接入 |

- 没有列出的显卡都不支持。名称必须完全一致，同系列的其他版本也不算，例如：NVIDIA RTX PRO 6000 Blackwell Workstation Edition, NVIDIA RTX PRO 6000 Blackwell Max-Q Workstation Edition, NVIDIA GeForce RTX 5090, NVIDIA GeForce RTX 5080, NVIDIA GeForce RTX 4080, NVIDIA GeForce RTX 3090, NVIDIA L40S, NVIDIA A100-SXM4-80GB, NVIDIA H100 80GB HBM3。
- 核验在同型号显卡上重算结果，所以只开放做过标定并登记的组合。
- 安装程序按显卡名称和显存选登记项，不需要也不能手填型号。环境类编号由公开登记文件的内容算出，显卡名称是其中一部分。
- 节点声明环境类时、以及每次派单时，链都会检查该模型是否允许这个编号；不允许就不派单。
- 一个操作者地址同时只能声明一个环境类。同一张卡要跑两种引擎，需要两个操作者地址，分别安装。
