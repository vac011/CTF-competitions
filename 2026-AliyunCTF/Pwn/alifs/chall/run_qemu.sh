#!/bin/sh
cd ./rootfs
gcc -static -o exp exp.c
gcc -static -o exp1 exp1.c
find . | cpio -H newc -o | gzip > ../rootfs.cpio.gz
cd ..
exec qemu-system-x86_64 \
    -m 128M \
    -kernel bzImage \
    -initrd rootfs.cpio.gz \
    -append 'rdinit=init console=ttyS0 oops=panic panic=1 quiet' \
    -monitor /dev/null \
    -cpu kvm64,+smep,+smap \
    -smp cores=1,threads=1 \
    -nographic \
    -drive file=/flag,if=virtio,format=raw,readonly