# link start

change skill存在数组越上界, 向上找到一个合法的skill结构体指针(在relo表中), 即可将攻防值改为一个极大的值, 然后打败3个level的敌人即可进入胜利结算画面。

```c
// OOB,数组越下界，找一个skill结构体指针
// struct method {
//     int atk;
//     int def;
//     char* method_name;
//     char* skill_name;
//     int buf
// }
v2 = read_int();
if ( v2 <= 3 ) 
*((_QWORD *)gHero + 10) = *(&g_hero_kill_type + v2);
```

在结算时, 输入字符串填满缓冲区即可与读入的flag拼起来一起打印出来。

```c
__int64 commemoration()
{
  int fd; // [rsp+Ch] [rbp-B4h]
  char buf[64]; // [rsp+10h] [rbp-B0h] BYREF
  _BYTE v3[104]; // [rsp+50h] [rbp-70h] BYREF
  unsigned __int64 v4; // [rsp+B8h] [rbp-8h]

  v4 = __readfsqword(0x28u);
  printf("what's your name:");
  read(0, buf, 0x40uLL);
  fd = open("/flag", 0);
  read(fd, v3, 0x64uLL);
  printf("I know what you want. I will remember you, %s", buf);
  return 0LL;
}
```
