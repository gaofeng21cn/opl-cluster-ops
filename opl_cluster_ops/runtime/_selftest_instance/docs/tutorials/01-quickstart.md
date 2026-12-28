# 01. Cluster Quickstart & SSH Key Login

Welcome to **OPL Demo Cluster** (`hpc.example.test`).

## First-Time Login

1. Sign in via Open OnDemand at `https://hpc.example.test` using your directory account (`@example.test`).
2. Upload your Ed25519 SSH public key (`~/.ssh/id_ed25519.pub`) or configure passwordless SSH to `edge-01.cluster.example.test`.

```bash
ssh -l alice edge-01.cluster.example.test
sinfo
```
