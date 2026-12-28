# Supported cards

Generated from `support-table.json`; do not edit: `python3 -m onboard.binding page`. Updated 2026-12-28.

| Card (as `nvidia-smi` names it) | Memory | Model | Status |
|---|---|---|---|
| NVIDIA GeForce RTX 4090 | 24 GB | Image, Illustrious-XL 2.0 | not open to operators yet |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | Image, Illustrious-XL 2.0 | not open to operators yet |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | Speech, Qwen3-TTS 1.7B CustomVoice | not open to operators yet |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | Video, Wan 2.2 image-to-video 480p | open |
| NVIDIA RTX PRO 6000 Blackwell Server Edition | 96 GB | Video, Wan 2.2 image-to-video 720p | open |

- Every card not listed is unsupported. The name must match exactly; other editions of the same series do not count, for example: NVIDIA RTX PRO 6000 Blackwell Workstation Edition, NVIDIA RTX PRO 6000 Blackwell Max-Q Workstation Edition, NVIDIA GeForce RTX 5090, NVIDIA GeForce RTX 5080, NVIDIA GeForce RTX 4080, NVIDIA GeForce RTX 3090, NVIDIA L40S, NVIDIA A100-SXM4-80GB, NVIDIA H100 80GB HBM3.
- Results are checked by computing them again on the same card model, so only calibrated and registered pairs are open.
- The installer picks the registration from the card's name and memory. The model of the card is never typed in. The environment class id is computed from the public registration file, and the card's name is part of it.
- The chain checks that the model allows the id when a node declares it and again at every dispatch; otherwise the node gets no order.
- An operator address declares one environment class at a time. To run two engines on one card, use two operator addresses and install each.
