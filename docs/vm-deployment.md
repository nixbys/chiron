# Running Chiron in a dedicated VM

[ADR 010](adr/010-vm-isolation.md) explains why the whole stack belongs in its own virtual
machine. These steps are the tested way to do it.

Tested on 2026-12-26 with Fedora Cloud 45 as the guest, rootless Podman 6.1, and QEMU/KVM
on a Fedora host. Any hypervisor works; only the snapshot commands are specific to QEMU.

## 1. Create the VM

| Resource | Tested with | Why |
|---|---|---|
| CPU | 8 cores | The model runs on the CPU; a one-word reply took about 5 seconds |
| RAM | 12 GB | OpenSearch, the vector store and `llama3.2:3b` run together |
| Disk | 80 GB | A fresh install used about 15 GB, before data or larger models |

- **Network:** use NAT, not a bridge. For engagements, run the VPN inside the VM so scan
  traffic never mixes with the host's.
- **Leave off** shared folders, clipboard sharing and USB passthrough.
- **Do not reuse** a personal SSH key, account or password inside the VM.

## 2. Install the stack

Run everything from here on inside the VM, as a normal user with `sudo`:

```bash
sudo dnf install -y git podman-compose

# Keep containers running after you log out, and start them again after a reboot
sudo loginctl enable-linger "$USER"
systemctl --user enable podman-restart.service

git clone https://github.com/nixbys/chiron.git
cd chiron
cp .env.example .env && chmod 600 .env

# Both defaults stop a service from starting, so replace them before the first run
sed -i "s/^EXEC_API_TOKEN=.*/EXEC_API_TOKEN=$(openssl rand -hex 32)/" .env
sed -i "s/^OPENSEARCH_PASSWORD=.*/OPENSEARCH_PASSWORD=Aa1-$(openssl rand -hex 16)/" .env

podman-compose -f docker-compose.yml -f docker-compose.security.yml --profile sidecars up -d --build
```

The first build took about six minutes, and the default model (2 GB) downloads after it.
Add any other API keys to `.env` inside the VM only.

## 3. First login

The first admin password is printed once. Read it before you recreate the container,
because the log goes with it:

```bash
podman logs chiron_odysseus_1 2>&1 | grep 'Temporary password'
```

Open `http://localhost:7000` in a browser inside the VM. If the VM has no desktop, use an
SSH tunnel from the host, then open the same address there:

```bash
ssh -N -L 127.0.0.1:7000:localhost:7000 user@vm
```

Sign in as `admin` and change the password. Then add the local model in Settings, as a
model endpoint with the base URL `http://odysseus-ollama:11434/v1`. A new install has no
endpoint until you do.

## 4. Check it works

```bash
podman ps -a --format '{{.Names}}: {{.Status}}'
curl -s http://localhost:9200
```

Every container should be `Up`, except `odysseus-ollama-pull`, which exits with 0 once the
model has downloaded. The second command should print the OpenSearch cluster name.

## 5. Snapshots

Take one after the setup above works, one before each engagement, and roll back after
opening untrusted samples. Shut the VM down first, so the databases are saved cleanly.
Most hypervisors have a snapshot button; with plain QEMU, on the host:

```bash
qemu-img snapshot -c clean disk.qcow2    # create
qemu-img snapshot -l disk.qcow2          # list
qemu-img snapshot -a clean disk.qcow2    # roll back
```

Rolling back discards everything since the snapshot, including findings and reports, so
export those first.

## 6. Get reports out

Reports are saved in the app container under `/app/data/reports`. Copy them out of the
container, then pull them from the host:

```bash
# in the VM
mkdir -p ~/export && podman cp chiron_odysseus_1:/app/data/reports/. ~/export/

# on the host
scp 'user@vm:export/*.pdf' .
```

Copy only the files you need, and never `data/` or `.env`: they hold the keys and sessions.
Treat anything built from untrusted input as untrusted on the host too.
