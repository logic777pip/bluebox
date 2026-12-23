# -*- coding: utf-8 -*-
"""soceng — 社工攻击（APT 常见投递/诱导）防御。

三块：
  attachments.py  邮件附件 / 投递文件（双扩展名 / RLO / 危险扩展 / Office 宏 / 压缩包 / 镜像）
  lnk.py          .lnk 解析 + 可疑命令行判定（powershell -enc / mshta / 隐藏窗口…）
  urls.py         钓鱼 URL / 域名（userinfo / IP 主机 / punycode / 品牌冒用 / typosquat / 可疑 TLD / IOC）
  usb.py          USB 投递面（autorun.inf / 快捷方式 / 隐藏文件 / 根目录 exe）

全部只读分析，不执行任何文件；输出结构与 ids.Detection 对齐（rule/score/severity/detail/evidence）。
"""
