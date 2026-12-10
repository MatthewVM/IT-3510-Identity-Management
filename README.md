# linux-idm

Central authentication for Linux: one OpenLDAP identity server, with SSSD on each client.

| File | Runs on | What it does |
|---|---|---|
| [`server/setup-server.sh`](server/setup-server.sh) | Identity server, once | Builds the identity server |
| [`server/idm`](server/idm) | Identity server, as root | Admin tool |
| [`server/idm-lite`](server/idm-lite) | Identity server, as root | Cut-down admin tool |
| [`client/idm-enroll.sh`](client/idm-enroll.sh) | Each client, once | Joins a host to the identity server |
| [`lab/prepare-vm.sh`](lab/prepare-vm.sh) | Each lab VM, once | Sets a VM's name and static IP |

## Quick start

```bash
# on the identity server
sudo ./server/setup-server.sh --domain example.internal
sudo idm host add web01 --hostgroup web

# on web01, with the bundle copied from /var/lib/idm/enroll/
sudo ./client/idm-enroll.sh web01.enroll
```

For lab and testing use only.
