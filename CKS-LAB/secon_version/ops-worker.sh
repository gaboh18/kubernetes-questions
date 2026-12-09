set -eu
export DEBIAN_FRONTEND=noninteractive
mkdir -p /etc/apt/keyrings /opt/cks-upgrade
curl -fsSL --retry 2 https://pkgs.k8s.io/core:/stable:/v1.35/deb/Release.key -o /etc/apt/keyrings/cks-kubernetes.asc
echo 'deb [signed-by=/etc/apt/keyrings/cks-kubernetes.asc] https://pkgs.k8s.io/core:/stable:/v1.35/deb/ /' > /etc/apt/sources.list.d/cks-kubernetes.list
apt-get update -o Acquire::Retries=2
apt-get install -y -o Dpkg::Options::=--force-confold --no-install-recommends openssh-server kubeadm=1.35.7-1.1 kubectl=1.35.7-1.1 kubelet=1.35.7-1.1
apt-mark hold kubeadm kubectl kubelet
cd /opt/cks-upgrade
apt-get download kubeadm=1.35.8-1.1 kubectl=1.35.8-1.1 kubelet=1.35.8-1.1
systemctl daemon-reload
systemctl restart kubelet
dpkg-query -W kubeadm kubectl kubelet
