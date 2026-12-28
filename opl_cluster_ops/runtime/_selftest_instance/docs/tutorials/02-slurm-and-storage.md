# 02. Slurm Job Submission & Storage Tiers

Use Slurm (`sbatch` / `srun`) for all compute workloads; keep login node sessions lightweight.

## Storage Layout

| Tier | Mount Path | Quota / Policy |
| --- | --- | --- |
| Hot Scratch | `/pool/pool1p` | High-IOPS parallel workspace |
| Hot Project | `/pool/pool2p` | Shared project directories |
| Cold Archive | `/pool/archive-z01` | Immutable read-only archive |

```bash
#!/bin/bash
#SBATCH --job-name=demo-train
#SBATCH --partition=gpu-a100
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=32G
python3 train.py
```
