"""lesshell 包引导（E10）。

lesshell/ 的模块之间全是平级导入（`import errors`、`import sym`…）——源码形态下
lesshell 目录本身就在 sys.path 上，天然成立。安装形态下本目录被映射为 `lesshell`
包，平级导入会找不到名字：这里把本目录挂回 sys.path，让两种形态同一套导入。

副作用说明（v0 已知，不装死）：`import lesshell.kernel` 与 `import kernel`
会是两个模块对象；产品入口（cli）与全部测试统一走顶层名字，不存在双实例。
Python API 不是 v0 承诺，别从外部 import lesshell.*。
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
