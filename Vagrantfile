# -*- mode: ruby -*-
# vi: set ft=ruby :
#
# Isolated VM for testing Linux ransomware-behavior detector with eBPF/BCC.
# Provisioning logic and guest-side helper files live in ./provision.

Vagrant.configure("2") do |config|
  config.vm.box = "ebpf-goose/jammy64"
  config.vm.hostname = "ebpf-goose-isolated"

  config.vm.synced_folder ".", "/opt/ebpf-goose",
    create: true,
    owner: "vagrant",
    group: "vagrant",
    mount_options: ["ro", "dmode=0755", "fmode=0644"]

  config.vm.provider "virtualbox" do |vb|
    vb.name = "ebpf-goose-isolated"
    vb.memory = 6144
    vb.cpus = 4

    vb.customize ["modifyvm", :id, "--clipboard", "disabled"]
    vb.customize ["modifyvm", :id, "--draganddrop", "disabled"]
    vb.customize ["modifyvm", :id, "--audio", "none"]
    vb.customize ["modifyvm", :id, "--usb", "off"]
  end

  config.vm.provision "shell", privileged: true, inline: <<-'SHELL'
    set -eu
    cp -a /opt/ebpf-goose/provision /tmp/ebpf-goose-provision
    find /tmp/ebpf-goose-provision -type f -name '*.sh' -exec chmod 0755 {} \;
    /tmp/ebpf-goose-provision/bootstrap.sh
  SHELL
end