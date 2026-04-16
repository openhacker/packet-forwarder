#! /bin/bash
#
# create 2 namespaces with running packet forwarder between veth pairs (with a veth pair connecting the namespace)
#
sudo ip netns add eud1
sudo ip netns add eud2

sudo ip link add eud1-side type veth peer name eud2-side
sudo ip link set eud1-side up
sudo ip link set eud2-side up

sudo ip link set  eud1-side netns eud1
sudo ip link set  eud2-side netns eud2
sudo ip netns exec eud1 ip link add veth-eud1 type veth peer name eud1
sudo ip netns exec eud2 ip link add veth-eud2 type veth peer name eud2

sudo ip netns exec eud1 ip link set lo up
sudo ip netns exec eud2 ip link set lo up

# sudo ip netns exec eud1 ip addr add 192.168.1.1/24 dev eud1-side
# sudo ip netns exec eud2 ip addr add 192.168.1.2/24 dev eud2-side
sudo ip netns exec eud1 ip link set dev eud1-side up
sudo ip netns exec eud2 ip link set dev eud2-side up
sudo ip netns exec eud1 ip addr add 192.168.100.1/24 dev eud1
sudo ip netns exec eud2 ip addr add 192.168.100.2/24 dev eud2
sudo ip netns exec eud1 ip link set dev eud1 up
sudo ip netns exec eud2 ip link set dev eud2 up
sudo ip netns exec eud1 ip link set veth-eud1 up
sudo ip netns exec eud2 ip link set veth-eud2 up
sudo ip netns exec eud2 ethtool  --offload eud2 rx off tx off 
sudo ip netns exec eud1 ethtool  --offload eud1 rx off tx off 
