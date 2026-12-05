"""离线学习内容：前置基础、逐题原理与工具关联，不包含题目答案。"""
FOUNDATIONS = {
    "classical": "先认识字符与字节：ASCII 的 A 是十进制 65、Hex 41；UTF-8 中一个汉字通常占多个字节。编码按公开规则改变表示，解码不需要密钥；加密需要密钥。古典密码通常只处理英文字母。",
    "stream": "一个字节有 8 位，取值 0～255。XOR（异或）同位相同得 0、不同得 1；a XOR k XOR k = a。流密码把明文字节与密钥流异或；伪随机生成器的可预测性会破坏安全性。",
    "symmetric": "对称加密用同一个秘密密钥加解密。AES 分组长度固定为 16 字节，密钥为 16/24/32 字节。ECB 逐块独立，CBC 让每块依赖前一块；IV 是初始向量。PKCS#7 用缺少的字节数补齐，整块对齐也补一整块。",
    "rsa": "模运算是取余：17 mod 5 = 2。gcd 是最大公约数；a 的模逆元 x 满足 a·x mod n = 1，仅 gcd(a,n)=1 时存在。RSA 中 n=pq，φ(n)=(p−1)(q−1)，ed≡1 mod φ(n)，c=m^e mod n，m=c^d mod n。",
    "pubkey": "公钥可公开，私钥必须保密。离散对数问题是从 g、p、g^x mod p 求 x；群的阶是元素数量，元素的阶是使 g^r=1 的最小正整数。签名用于验证身份与完整性；签名随机数 k 必须保密且按算法要求生成。",
    "hash": "哈希把任意长度消息映射成固定长度摘要。MD5 的 Hex 摘要是 32 字符，SHA-256 是 64 字符；长度只能辅助判断算法。哈希没有通用解密操作；字典攻击是枚举候选后重新计算比较。CRC 是校验码，不能提供密码学完整性保护。",
    "lattice": "向量是一列数，格是基向量的整数线性组合。LLL 把格基变短，Babai 近似找最近格点；它们不会自动解决任意密码问题。需要先把模方程、小误差与未知量编码为格，并选好缩放系数。建议先完成模逆元、LCG 和 RSA 基础题。",
    "cracking": "口令破解是对候选密码计算相应验证值再比较。盐值使同一口令产生不同摘要；迭代次数增加每次猜测成本。先识别格式、提取哈希，再选字典与规则，最后验证恢复的口令能否打开附件。",
}

# name | principle | first steps and pitfall | related tool
_ROWS = """
intro-hex|Hex 每两位表示一个字节；66 是十六进制，等于十进制 102，对应字符 f。|把完整附件作为 Hex 解码一次，再按 UTF-8 显示。不要把 Hex 字符串当十进制数字。|hex
intro-base64|Base64 每 3 字节变成 4 个字符，末尾可能用 = 补齐；它不提供保密性。|选择 Base64、解码，粘贴附件。保留大小写和末尾 =，不要重复解码已经可读的结果。|base
intro-ascii|ASCII 用 0～127 表示字符；102、108 分别表示 f、l。|选择十进制字节解码，把空格分隔的数值还原成文本。不要把数字字符本身当作明文。|bytes
intro-binary|二进制每位是 0 或 1；8 位组成一个字节，例如 01000001 对应 A。|选择二进制字节解码，每 8 位为一组。保留前导零，不能把 01000001 当十进制。|bytes
intro-rot13|ROT13 是固定移动 13 位的凯撒密码；重复两次还原。数字、下划线和括号不变。|选择解密，位移 13，粘贴附件；先手算 A→N、N→A 再运行。|caesar
intro-xor|同一个值异或两次会抵消：c=m XOR k，因此 m=c XOR k。|密文选 Hex，密钥选 Hex 并填入附件给定的单字节值。不要把 2a 当作两个文本字符。|xor-manual
intro-hash|字典匹配通过计算每个候选的 SHA-256 并比较摘要来确定原口令。|附件已给出候选词和目标摘要，逐个计算 SHA-256；命中后按题面格式包成 flag。输入不要带换行。|hash
intro-mod|a mod n 是除法余数，例如 23 mod 7 = 2，结果在 0～n−1。|按附件顺序计算余数，再把每个余数当作十进制 ASCII 字节转文本。先取余，再转字符。|bytes
base-nested|Base16/32/64/85 可能互相嵌套；每剥一层都得到下一层的字节。|观察字符集与长度，尝试一层后检查输出是否合理；记录每一步，避免把可打印乱码直接当答案。|auto
caesar-rot|凯撒加密是 c=(m+k) mod 26，解密减 k；未知位移只需尝试 26 种。|先识别字母范围，再枚举位移。英文评分只给候选排序，最终要检查完整可读文本。|caesar
vigenere-classic|维吉尼亚按循环密钥使用多个凯撒位移。正确密钥长度分列后，每列接近单表移位。|先比较各长度的 IC，再逐列做频率分析；短文本统计波动较大，需检查长度倍数。|vigenere
substitution-hillclimb|单表替代保留字母频率与重复结构；bigram 衡量相邻字母组合是否像英文。|统计频率后交换映射来提高评分，多次随机重启。高分是启发式线索，不保证已找到正确映射。|substitution
affine-brute|仿射加密 c=(a·m+b) mod 26；解密需要 a 的逆元，所以 gcd(a,26)=1。|枚举 12 个合法 a 与 26 个 b，再检查候选英文。不能对不可逆的 a 直接求逆。|affine
playfair-keysearch|Playfair 把字母对放进 5×5 方阵，按同行、同列、矩形规则替换，通常合并 I/J。|用候选密钥构造方阵，按字母对解密并评分。插入的填充字母应结合上下文判断。|playfair
hill-knownpt|Hill 用矩阵做模 26 乘法；已知明密文块可以建立线性方程恢复矩阵。|统一行列向量约定，挑可逆明文矩阵求密钥，再验证其他块。模 26 下非零行列式也可能不可逆。|hill
aes-key-from-secret|把公开用户名直接做 MD5 可得到 AES 长度的值，但不产生秘密性。|阅读附件确认派生过程、模式、IV 和填充，再按相同字节规则还原密钥。MD5 原始 16 字节不同于 32 字符 Hex。|aes
des-mitm|双重加密 C=E_k2(E_k1(P)) 可在中间状态相遇，减少两重枚举成本。|存储第一层候选中间值，再用第二把密钥反向查表；用额外明密文对排除碰撞。|hex
cbc-bitflip|CBC 解密 P_i=D(C_i) XOR C_(i−1)，第一块则 XOR IV；改变前块可定向改变后块。|对齐目标字段，计算旧字节 XOR 新字节的差分并作用于 IV 或前块；前块明文可能损坏。|xor-manual
ecb-byte-at-a-time|ECB 同明文块产生同密文块；可控前缀能把未知字节对齐到块尾。|先确认块长与 ECB 重复块，再构造 256 字节字典逐字节匹配。前缀长度和块索引必须一致。|aes
padding-oracle|CBC 解密中，服务器泄露填充是否合法可让攻击者逐字节恢复中间值。|从末字节开始控制前一块，构造 01、02 02 等填充；排除偶然合法填充的假阳性。|aes
rc4-keystream-reuse|相同密钥流使 C1 XOR C2=P1 XOR P2；已知一段明文即可恢复对应密钥流。|用已知明文与密文求密钥流，再作用到另一条密文同位置。未知位置不能凭空恢复。|xor-known
xor-repeating-key|重复密钥 XOR 按密钥周期循环；归一化汉明距离可猜周期，同列共享一个密钥字节。|比较多个长度并分列爆破，检查候选倍数与完整明文；短密文的统计分数可能误导。|xor-repeat
lcg-recover|LCG 满足 x_(i+1)=(a·x_i+c) mod m，连续差分可消去 c 并恢复模数候选。|先由差分构造 m 的倍数取 gcd，再求 a、c；检查逆元存在，并用全部样本验证。|lcg-params
lcg-truncated|只泄露输出高位时，未知低位可建模为有界误差并交给格算法。|明确移位位数与状态更新顺序，构造格后检查每个恢复状态的高位。高位值不等于完整状态。|lcg-trunc
mt19937-clone|MT19937 的输出 temper 变换可逆；624 个完整连续输出能恢复一组内部状态。|逐个 untemper，再按相同输出边界设置状态并预测。截断输出或跨过采样点不能直接套用。|mt
rsa-baby|若 n 可以分解，p、q 就能给出 φ(n)，从而计算私钥 d 并解密。|分解 n，验证 p·q=n，计算 d 后模幂解密，再把整数转为大端字节。|rsa-factor
rsa-common-modulus|同明文同 n 且 gcd(e1,e2)=1 时，贝祖系数把两份密文组合成 m。|求 a·e1+b·e2=1，计算 c1^a·c2^b mod n；负指数需要对应密文可逆。|rsa-common
rsa-broadcast|无随机填充的同一明文用小 e 发给至少 e 个互素模数，可用 CRT 拼出 m^e。|检查模数两两互素，CRT 合并后取整数 e 次根，并验证根的 e 次方精确等于结果。|rsa-broadcast
rsa-small-e|无填充且 m^e<n 时未发生模约减，密文就是普通整数 m^e。|取精确整数 e 次根并重新加密验证；不能用浮点开根，也不能仅凭 e 小就断定条件成立。|rsa-small-e
rsa-shared-prime|两个 RSA 模数共享素数时，gcd(n1,n2) 就泄露因子。|对模数两两求 gcd，确保结果严格介于 1 和 n 之间，再求私钥。|rsa-shared
rsa-fermat|相近素数让 n=a²−b² 中的 a 接近 ceil(sqrt(n))。|递增 a，检查 a²−n 是否为完全平方数，再验证 (a−b)(a+b)=n；素数相距远时开销很大。|rsa-fermat
rsa-wiener|私钥指数过小时，e/n 的连分数收敛分数可能泄露 k/d。|逐个候选恢复 φ(n)，用二次方程与判别式平方检验 p、q，再验证解密。|rsa-wiener
rsa-lsb-oracle|RSA 乘法性质让密文乘 2^e 对应明文倍增；奇偶反馈逐步缩小明文区间。|按轮更新有理数区间，避免浮点误差，最后对邻近整数重新加密验证。|nt
rsa-franklin-reiter|同模数、同指数下的线性相关明文可建立两个具有公共根的多项式。|由消息关系构造多项式并在 Z_n 上求 gcd；系数求逆失败可能反而泄露 n 的因子。|rsa-franklin
rsa-coppersmith|已知素因子足够多的高位，可把未知低位写成多项式的小根问题。|明确高位位数与未知界限，构造并约化格，再用 gcd 验证候选因子；泄露不足时不保证成功。|rsa-coppersmith
rsa-sign-forgery|小指数与宽松签名解析组合可让近似立方根通过不完整的编码检查。|阅读验证器实际检查的字节位置与长度，再构造候选并本地验证；严格填充校验会阻止此思路。|rsa-small-e
dsa-nonce-reuse|DSA 满足 s=k^−1(H(m)+xr) mod q，同 k 的两次签名可相减消去私钥项。|先确认 r 相同，再恢复 k 与 x；摘要必须使用题目的算法与整数截断规则，并验证公钥。|nt
dsa-biased-nonce|签名随机数的部分比特泄露把私钥恢复转成带小误差的模方程。|从签名公式整理 HNP 样本，统一高低位与符号，恢复候选后验证每条签名。|hnp
elgamal-malleable|ElGamal 密文 (g^k,m·y^k) 的第二分量可乘常数，解密结果也随之缩放。|写出密文变换后的明文关系，再根据 oracle 限制选乘数；所有运算在题目指定群中进行。|nt
dh-pohlig-hellman|元素阶分解成小素数幂时，离散对数可拆成各子群问题，再用 CRT 合并。|先求实际元素阶并分解，逐个子群恢复余数，合并后验证 g^x。模数大小本身不代表子群安全性。|dlog
ecc-pohlig-hellman|椭圆曲线上的点用加法群运算，光滑点阶同样能拆成较小子群离散对数。|确认曲线参数和基点阶，在各子群恢复标量并 CRT 合并；不要把曲线坐标直接当普通乘法群。|ec
md5-collision|碰撞是两条不同消息摘要相同，不等于从摘要反推出原文。|比较附件字节差异与摘要，再查看验证器的前后缀处理；给碰撞消息添加任意相同前缀通常不保留碰撞。|hash
md5-length-extension|MD5 的摘要暴露可继续迭代的内部状态，可扩展 secret 与 message 拼接形式的 MAC。|猜测秘密长度，计算 glue padding，再追加后缀；原长度包括 secret 的字节数，不能把此法套到 HMAC。|len-ext
password-rules|字典词加大小写、数字、leet 等规则形成候选，再逐个比较目标摘要。|确认算法与编码，先小字典再加规则；区分未命中与读错文件、盐值或输入换行。|hash-crack
crc32-forgery|CRC 基于 GF(2) 的线性结构，可通过解线性方程构造命中特定校验值的补丁。|固定前缀并求 4 字节补丁，重新计算完整 CRC 验证；补丁是原始字节，未必可打印。|crc-patch
knapsack-merkle-hellman|背包加密把所选公钥权重求和；低密度子集和可嵌入格寻找短向量。|构造带目标和的格并缩放，检查候选是否全为 0/1 且加权和等于密文；注意比特顺序。|knapsack
hnp-hidden-number|HNP 用多个 a·x−e≡c mod p 且 e 很小的样本约束同一个未知 x。|统一误差界 B、符号与模数，构造格后验证所有残差确实在界内。样本不足可能无法恢复。|hnp
lwe-toy|LWE 样本是带小噪声的模线性方程 b=A·s+e mod q，玩具参数可让格攻击恢复秘密。|先核对矩阵方向、维度与噪声界，再建立嵌入格；验证恢复秘密对所有样本产生的小残差。|hnp
ntlm-crack|NTLM 是对口令的 UTF-16LE 字节求 MD4，原始 NTLM 没有盐。|识别附件格式，选 NT 格式字典攻击，再用恢复口令计算验证；UTF-8 与 UTF-16LE 摘要不同。|hash-crack
zip-crack|ZipCrypto 压缩包需先提取可供破解器验证的密码数据，再枚举口令。|用 zip2john 提取后交给 john，最后用所得口令实际解压验证。压缩包不是可以直接粘贴的哈希文本。|hash-crack
ssh-key-crack|加密 SSH 私钥通过口令派生密钥保护私钥内容，格式决定所需提取器。|用 ssh2john 提取验证数据，字典破解后用 ssh-keygen 检查口令；私钥文件不能当普通摘要输入。|hash-crack
shadow-crack|$6$ 表示 sha512crypt，包含盐与可选 rounds 参数，区别于普通 SHA-512。|保留完整 $6$ 字段交给支持 crypt 格式的工具，命中后验证；不能用普通 sha512(text) 代替。|hash-crack
"""
PROFILES = {r.split('|')[0]: r.split('|')[1:] for r in _ROWS.strip().splitlines()}

TASKS = {
    "intro-hash": ("候选词与 SHA-256",
        "在 data.txt 的候选词中找出 SHA-256 与第一行一致的词。计算时只使用候选词本身，去掉行末换行。",
        "提交 flag{命中的候选词}。"),
    "intro-mod": ("取余还原文本",
        "用 data.txt 第一行的模数对其余整数依次取余，再将结果作为十进制字节解码。",
        "提交还原后的完整 Flag。"),
    "md5-collision": ("MD5 碰撞 · 对比文件",
        "使用附件中的两个不同样本，准备 good.bin 和 evil.bin。两个文件应分别保留对应样本作为开头，每个文件超过 200 字节，MD5 相同且 SHA-256 不同。",
        "将两个文件放入本地材料目录，运行 verify.py。提交验证通过后输出的完整 Flag。"),
    "md5-length-extension": ("MD5 长度扩展 · 验证消息",
        "先在「实验实例」启动本地服务。使用服务给出的消息与 MAC，准备包含管理员字段且能通过服务验证的扩展消息。",
        "提交服务验证通过后返回的完整 Flag。"),
    "password-rules": ("MD5 候选词 · 找到 admin 条目",
        "hashes.txt 包含五条无盐 MD5 摘要，wordlist.txt 是题目词表。题目要求找出 admin（user5）条目的口令，其余条目可用于检验流程。",
        "按原大小写与符号提交 flag{admin 的口令}。"),
    "crc32-forgery": ("CRC32 · 对比校验值",
        "阅读 appeal.txt 和验证器的检查条件，准备满足验证要求的修改后文件。",
        "提交本地验证器通过后输出的完整 Flag。"),
    "rsa-sign-forgery": ("RSA · 本地签名验证",
        "阅读题目给出的公钥参数与 verify.py 的验证条件。题目目标是为指定消息取得能通过本地验证器的签名。",
        "提交本地验证器通过后输出的完整 Flag。"),
    "rsa-baby": ("RSA 入门 · 还原消息",
        "使用附件给出的 RSA 模数、公钥指数和密文，还原明文字节。",
        "提交 flag{解出的明文}。"),
    "ecc-pohlig-hellman": ("椭圆曲线 · 恢复标量",
        "从 ecc.json 给出的曲线、基点 G 和点 Q 中找出满足 Q = kG 的标量 k。",
        "将 k 按大端转换成字节，提交 flag{解出的文本}。"),
    "ntlm-crack": ("NTLM · 找到管理员口令",
        "附件列出了多个实验账户的摘要，题目目标是恢复 Administrator 条目的口令。",
        "按原大小写与符号提交 flag{Administrator 的口令}。"),
}

# 为题解中引用的库函数和外部依赖提供与实际功能一致的入口。
TOOL_NOTES = {
    "intro-mod": [("nt", "先用「批量取余」，再用字节工具解码。")],
    "md5-collision": [("hash", "分别读取两个文件，对比 MD5 与 SHA-256。最终以本地验证器为准。")],
    "md5-length-extension": [("len-ext", "对应题解中的 ctfk.md5_lenext。服务交互由该题的实验实例提供。")],
    "aes-key-from-secret": [("hash", "计算摘要；题目所需的原始字节可用 Hex 表示。")],
    "des-mitm": [("hex", "仅用于查看字节。完整双 DES 流程见本题参考脚本。")],
    "ecb-byte-at-a-time": [("aes", "用于已知密钥的独立 AES 运算。题目服务请从「实验实例」启动。")],
    "padding-oracle": [("aes", "用于已知密钥的独立 AES 运算。题目服务请从「实验实例」启动。")],
    "rsa-lsb-oracle": [("nt", "数论工具只提供单步计算；题目交互请查看本题材料。")],
    "rsa-sign-forgery": [("nt", "题解中的 ctfk.iroot 对应「整数开根」操作。最终结果由本地验证器检查。")],
    "lwe-toy": [("script", "题解中的 ctfk.lll 是 Python 库函数。此题的矩阵构造见参考脚本。")],
    "dsa-nonce-reuse": [("nt", "用于模运算。题目的签名参数处理见参考脚本。")],
    "elgamal-malleable": [("nt", "用于模运算。实验交互由本题附件提供。")],
    "password-rules": [("hash", "可复核单条摘要。题解中的 hashcat 是外部程序，可在资源页检查。")],
    "ntlm-crack": [("resources", "John the Ripper 和 rockyou 由本机资源探测提供。")],
    "zip-crack": [("resources", "zip2john 属于 John the Ripper Jumbo。压缩包无法粘贴到普通哈希工具。")],
    "ssh-key-crack": [("resources", "ssh2john 属于 John the Ripper Jumbo。私钥文件需使用相应的格式工具。")],
    "shadow-crack": [("resources", "John the Ripper 或 hashcat 用于完整的 sha512crypt 字段。普通 SHA-512 只能计算原始摘要。")],
}

WELCOME = """## 从这里开始
CTF 是通过分析材料找出约定答案的练习。本项目答案通常形如 flag{...}，找到后在题页提交，正确才记录进度。附件是输入数据；题解与参考脚本用于做完后的复盘。

## 先记住四件事
- 文本、字节、整数是不同表示。字母 A → ASCII 65 → Hex 41 → 二进制 01000001。
- 编码可直接逆转；加密需要密钥；哈希通常只能通过猜测并比较来匹配。
- 空格、换行、大小写和前导零都可能改变结果。先看输入格式，再选工具。
- 每次只做一个变换，记录输入和输出，最后用正向运算检查结果。

## 推荐学习顺序
先完成下面的 8 道起步题（每题约 5～10 分钟），再尝试 caesar-rot、base-nested、xor-repeating-key 和 rsa-baby。后续按古典密码 → XOR → 模运算与 RSA → 分组密码 → 哈希与公钥 → 格密码推进。

## 卡住时如何继续
先读题页“本题知识点”，再查看一条提示。工具页的“填入示例”使用独立示例帮助理解格式。仍然卡住时查看题解，亲自重做并解释每一步的输入、输出与原因。
"""

def challenge_knowledge(c):
    principle, practice, tool = PROFILES.get(c['name'], (
        c['technique'], '先阅读附件中的格式和参数，结合分步提示验证思路。', 'nt'))
    return {"tool": tool, "markdown": (
        "## 前置基础\n" + FOUNDATIONS[c['category']] +
        "\n\n## 本题要掌握\n" + c['technique'] + "。\n" + principle +
        "\n\n## 从哪里动手与易错点\n" + practice +
        "\n\n## 完成后的自检\n解释本题输入是什么、每一步为什么可行，再用正向运算或附件验证器核对结果。参考题解放在单独的题解标签中。")}


def challenge_task(c):
    title, goal, submission = TASKS.get(c["name"], (
        c["name"], c["description"], "提交按题目材料还原或由验证器返回的完整 Flag（flag{…}）。"))
    return {"title": title, "goal": goal, "submission": submission}


def related_tools(c):
    name = c["name"]
    primary = challenge_knowledge(c)["tool"]
    notes = TOOL_NOTES.get(name, [])
    if name in {"des-mitm", "ecb-byte-at-a-time", "padding-oracle", "rsa-lsb-oracle",
                "rsa-sign-forgery", "lwe-toy", "dsa-nonce-reuse", "elgamal-malleable",
                "ntlm-crack", "zip-crack", "ssh-key-crack", "shadow-crack"}:
        return notes
    return notes if any(tool == primary for tool, _ in notes) else [(primary, ""), *notes]
