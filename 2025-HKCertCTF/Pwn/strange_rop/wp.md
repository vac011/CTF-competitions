# strange_rop

一个简单的数组负越界, 还给了system后门函数, 且给了`pop rdi; ret`的gadget, 又直接给了"/bin/sh"字符串.

直接越界覆盖调用函数的返回地址并在下面布置rop链即可。
