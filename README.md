# 微信自动回复

在已经登录的 Windows 微信 4.x 上监听指定会话，从本地数据库读取新消息，把回复发到已经打开的独立聊天窗口。

只处理这台电脑上你自己登录的微信。密钥、明文库、日志和 API 密钥留在本机，不要提交到仓库。使用前先看文末的[免责声明](#免责声明)。

## 它做什么

- 群聊：有人艾特了配置里的名字，并且艾特后面还有内容，才回复。
- 一对一：对方发来新文字就回复。图片和可读文件会先在本地整理，再交给大模型。
- 第一次启动只记下当前水位，不回复历史消息。
- 监听开着就回复，不按钟点停止。`config.ini` 改完保存，下一轮会读到新配置。

## 边界

发送只走已经打开的独立聊天窗口：按窗口标题找到窗口，打开微信的无障碍树，写入输入框并发送。窗口可以最小化。

下面这些做法不在本工程里：

- 不切换微信主窗口去发送。主窗口标题固定是「微信」。
- 不往本地数据库写一行来冒充发送。
- 不接入另一套微信登录或客户端内部协议。

大模型目前只接 Cursor Agent API：`POST /v1/agents` 创建代理，之后对同一个 id 发 `runs`，轮询到 `FINISHED`。同一个会话会接着上次的对话。`config.ini` 里的地址和模型名只对这一家有效。换成别的接口要改 `bot/wechat_bot.py` 里的 `cursor_reply`。

## 环境

- Windows 上跑自动回复。数据层覆盖微信 4.x，见下方「支持范围」。本机已在微信 4.2.1.52 上验证发送。
- Python 3.10，路径写在 `启动监听.bat` 里：`C:\Program Files\Python310\python.exe`
- 发送：`pywin32`、`comtypes`、`uiautomation`、`numpy`
- 读库：`pycryptodome`、`zstandard`；提取密钥还要 `frida`（见 `wechat_decrypt/requirements-windows.txt`）
- 一对一里的 wxgf 原图要本机有 `ffmpeg`

```powershell
python -m pip install pywin32 comtypes uiautomation numpy pycryptodome zstandard frida
```

## 快速开始

有两步。这个账号的密钥已经能打开库时，跳过第一步。

### 1. 提取密钥

在 `wechat_decrypt` 目录运行：

```powershell
python scripts\windows\extract_raw_key.py
```

这一步会关掉所有微信。提示出现后，从看得见的桌面手动打开微信，登录要代理的那个账号。数据目录用仓库根目录 `config.ini` 里的 `data_root`。当前窗口已经设置了 `WECHAT_DATA_ROOT` 时，以环境变量为准。

成功后，密钥留在 `wechat_decrypt\key_windows.txt`，并按账号另存到 `private\keys\账号目录\key_windows.txt`。再提取另一个号不会覆盖已经有的密钥。这把密钥属于这台电脑上的这一个账号。微信大版本升级后如果这个号的库打不开，只重新提取这一个号。

不要把密钥打印出来，也不要写进文档或提交到仓库。

### 2. 启动监听

1. 复制 `config.example.ini` 为 `config.ini`，填账号、会话和 API 密钥。
2. 电脑微信已登录 `account` 指定的那个号。两个客户端可以同时登录。
3. 要回复的会话都已经打开成独立窗口。窗口标题必须和配置里的名字完全一致。
4. 双击 `启动监听.bat`。它会先关掉旧的监听，再启动 `bot\wechat_bot.py watch`。

看到 `watch start` 就是起来了。关掉这个窗口，监听就停。改过代码之后要重新双击，新代码才会生效。

程序用 `account` 对应的密钥读库，并且只把回复发到打开这个号数据库的那个微信进程。换号时水位会自动重置，不用删 `watch_state.json`。

## 配置

`config.ini` 含密钥，已被 `.gitignore` 排除。仓库里只提交 `config.example.ini`。

```ini
[sessions]
; 独立窗口标题，多个用英文逗号隔开。
group = 群名
private = 对方显示名

[binding]
; 窗口标题对不上联系人显示名时写成：窗口标题=wxid
; 群名=xxxxxx@chatroom

[mention]
; 群聊里被艾特的名字，不用写 @。
at_name = 自己的昵称

[schedule]
interval_seconds = 10

[reply]
prefix = 【自动回复】

[cursor]
api_base = https://api.cursor.com
api_key =
model =
timeout_seconds = 180
poll_seconds = 3

[wechat]
; xwechat_files 目录。留空则沿用 wechat-decrypt 的默认查找。
data_root =
; 昵称或微信号。只保存过一个号的密钥时可以留空。
account =
```

`account` 按昵称或微信号匹配，大小写不敏感，整段相等才算对上。

## 回复规则

每条回复前面加配置里的前缀，默认 `【自动回复】`。前缀和正文在同一行。

- 群聊只处理文本。微信会把艾特和图片或文件拆成两条，不会把相邻消息拼在一起。群里的图片、视频、文件、语音不单独回复。
- 一对一文字直接交给大模型。
- 一对一图片只认原图 `{资源 id}.dat`。JPEG、PNG、GIF、WebP 直接附上。wxgf 先抽出 HEVC，再用 ffmpeg 转成 JPEG。解不开或画面明显坏掉时回复「解析失败」，不用缩略图或气泡缓存。
- 一对一文本文件读进提示词。Excel、Word、PDF 先抽出文字，抽不出则回复「解析失败」。压缩包不解开，回复「解析失败」。
- 一对一视频、语音不交给模型，回复「不支持」。
- 自己发出的带前缀消息不会再触发一轮回复。

一轮的顺序是：重读配置，刷新这些会话的明文库，按 `local_id` 取出新消息，生成回复，发到对应独立窗口。无论发送成功与否，水位都前移，避免同一条反复调用大模型。解密失败或文件还在变化时跳过这一轮，水位不动。独立窗口没开时消息仍然读得到，但发不出去，只记日志。

联系人重名时不猜。`find_contact()` 对上多个人时，这个会话不监听，日志里写出候选人，等 `[binding]` 里写上明确的 wxid。

## 数据怎么读

Windows 上不能把微信正在使用的加密库当成实时数据库打开。

1. 用本机 raw key 解密。64 位十六进制，按账号放在 `private/keys/`。
2. 读取加密库和 WAL，只采用已提交的页。
3. 解密结果放在 `private/decrypted/`，查询只读这份镜像。
4. 监听只解密配置里那些会话所在的消息库，不每轮解密全部库。

会话名先解析成 wxid。消息表名是 `Msg_` 加上该 wxid 的 MD5。水位记在 `private/watch_state.json`。自己发的消息会被排除。

新消息要等微信把 WAL 提交、这一轮解密完成才可见。延迟是轮询间隔加上这几个库的解密时间。

## 目录

```text
启动监听.bat              关掉旧监听并启动
config.example.ini        配置模板
bot/
  wechat_bot.py           监听、调用大模型、独立窗口发送
  standalone_hotgate.py   打开发送用的无障碍树
  watch_db.py             按水位从明文库取新消息
  media_prepare.py        一对一图片和文件的本地整理
wechat_decrypt/           本地数据库层，代码原样保留
private/                  运行时目录，不进版本库
  keys/                   按账号存放的密钥
  decrypted/              明文镜像
  watch_state.json        每个会话的 local_id 水位
  cursor_agent.json       每个账号、每个会话的大模型会话 id
  watch.log
```

机器人通过 Python 调用 `wechat_decrypt` 的解密、联系人解析和消息解码，不把查询逻辑抄进 `bot/`。

## 支持范围

数据层整库来自 [freanocank/wechat-decrypt](https://github.com/freanocank/wechat-decrypt)，版本范围与它一致。

- 微信 4.x。解密按 4.0 的 SQLCipher v4。Windows 密钥提取覆盖过 4.1.12.55 那套内存布局，本工程又在 Windows 微信 4.2.1.52 上跑通过自动回复。
- macOS 与 Windows 都能读库。macOS 用 raw key 只读打开加密库；Windows 先做成私有明文镜像，再只读查询。
- 自动回复的发送只在 Windows 上。微信大版本升级后如果这个号的库打不开，只重新提取这一个号的密钥。上游不保证每一个后续 4.x 小版本都不用再提取。

## 可扩展能力

下面这些能力已经在 `wechat_decrypt/` 里，和上游声明的一致。当前机器人只用了解密、联系人解析和消息解码。要做监视、统计、导出或事件判断，调用这些现成入口，不必再接一遍数据库。

- 列出会话，解析备注、昵称、微信号和群名。
- 跨多个数据库分片读取、搜索、总结和统计消息。
- 识别拍一拍、撤回、群/好友变更、红包、转账、通话、置顶及未知系统事件。
- 解析音乐、视频链接、视频号/直播、小程序、文件、引用及未知分享卡片，保留标题、描述、来源和 URL。
- 按联系人和日期范围完整导出，不设人为条数上限。
- 用 Whisper 转写已经下载到本地的 SILK 语音。模型约 3 GB，默认不下载；普通导出在没有模型时保留语音标记。
- 自检安装状态，但不暴露 raw key。
- 提供已验证的 macOS 与 Windows 密钥/解密流程。

命令行入口是 `wechat_decrypt/scripts/common/query.py`：`list`、`read`、`search`、`recent`、`summary`、`events`、`stats`、`media`、`openfile`。导出在 `export_chat.py`，转写在同目录的语音脚本。`server.py` 把同一套读库做成 6 个 MCP 工具：`wechat_list_chats`、`wechat_read_chat`、`wechat_search_messages`、`wechat_recent_messages`、`wechat_chat_summary`、`wechat_system_events`。

稳定事件码包括 `pat`、`recall`、`group_join`、`group_remove`、`group_leave`、`group_rename`、`group_notice`、`group_admin`、`group_owner`、`group_disband`、`friend_added`、`red_packet`、`payment`、`call`、`chat_pinned` 和 `system`，也可以直接用中文标签筛选。这些事件现在只是库里的记录。要对它们做发送以外的动作，仍然得走已经打开的独立窗口。

## 致谢

<!--
数据层整库来自 https://github.com/freanocank/wechat-decrypt
MIT，Copyright (c) 2026 cocofeng
仓库早前地址 https://github.com/tzwkb/wechat-decrypt 指向同一项目。
贡献者：
- https://github.com/freanocank
  仓库维护。Windows 与 macOS 上的微信 4.x 本地库解密、查询、导出和转写。
- https://github.com/Lee-Juntong
  完整文本保留、查询参数校验与流式读取、会话列表分页、Windows 自定义数据目录与附件定位、SQLCipher 逐页认证、已提交 WAL 快照。
  https://github.com/freanocank/wechat-decrypt/pull/7
  https://github.com/freanocank/wechat-decrypt/pull/8
  https://github.com/freanocank/wechat-decrypt/pull/9
  https://github.com/freanocank/wechat-decrypt/pull/10
  https://github.com/freanocank/wechat-decrypt/pull/11
  https://github.com/freanocank/wechat-decrypt/pull/12
  https://github.com/freanocank/wechat-decrypt/pull/13
  https://github.com/freanocank/wechat-decrypt/pull/14
- https://github.com/ShiTan-677
  按数据库分片解析发送者、联系人唯一匹配、附件导出防覆盖；逐消息本地媒体清单。
  https://github.com/freanocank/wechat-decrypt/pull/3
  https://github.com/freanocank/wechat-decrypt/pull/4
  https://github.com/freanocank/wechat-decrypt/pull/5
  https://github.com/freanocank/wechat-decrypt/issues/6
- https://github.com/Allen-CDA
  诊断 Windows 微信 4.1.12.55 密钥提取失败，并提出多 SHA-512 入口挂钩与进程检测建议。
  https://github.com/freanocank/wechat-decrypt/issues/1
本仓库只删除了该库的说明文档，代码与 LICENSE 保留。
-->

本地数据库层整库来自 [freanocank/wechat-decrypt](https://github.com/freanocank/wechat-decrypt)（MIT，Copyright (c) 2026 cocofeng）。[tzwkb/wechat-decrypt](https://github.com/tzwkb/wechat-decrypt) 是同一项目的早前地址。本仓库保留它的全部代码和 `wechat_decrypt/LICENSE`，去掉了原仓库里的说明文档。

- [freanocank](https://github.com/freanocank)：仓库维护。微信 4.x 本地库的解密、查询、导出和转写。
- [Lee-Juntong](https://github.com/Lee-Juntong)：完整文本保留、查询校验与流式读取、会话列表分页、Windows 数据目录与附件定位、SQLCipher 逐页认证、已提交 WAL 快照（[pull/7](https://github.com/freanocank/wechat-decrypt/pull/7) 至 [pull/14](https://github.com/freanocank/wechat-decrypt/pull/14)）。
- [ShiTan-677](https://github.com/ShiTan-677)：按分片解析发送者、联系人唯一匹配、附件导出防覆盖（[pull/3](https://github.com/freanocank/wechat-decrypt/pull/3)、[pull/4](https://github.com/freanocank/wechat-decrypt/pull/4)、[pull/5](https://github.com/freanocank/wechat-decrypt/pull/5)），以及逐消息媒体清单（[issue/6](https://github.com/freanocank/wechat-decrypt/issues/6)）。
- [Allen-CDA](https://github.com/Allen-CDA)：诊断 Windows 微信 4.1.12.55 的密钥提取失败，并提出多 SHA-512 入口挂钩与进程检测建议（[issue/1](https://github.com/freanocank/wechat-decrypt/issues/1)）。

## 免责声明

本项目供你本人在自己的电脑上读取自己的微信本地数据，并给已经打开的会话做自动回复。它与腾讯、微信官方无关，也不是官方接口。

使用即表示你确认：

- 相关账号、聊天记录和文件属于你本人，或你已获得权利人的授权。不要用它读取、导出或回复别人的账号。
- 自动回复会以当前登录的微信发出去。发出的内容、发给谁、是否打扰对方，由你自己负责。
- 微信客户端协议可能不允许这类用法。账号限制、封号、聊天记录丢失、密钥失效，以及因回复内容引起的纠纷，由使用者自行承担。
- 密钥、明文库、聊天内容和 API 密钥都是敏感数据。不要提交到仓库，不要贴到日志、截图或公开场合。
- 软件按「现状」提供，不做任何明示或暗示的保证。作者和贡献者不对本仓库的使用后果承担责任。

## 许可

`wechat_decrypt/` 使用上游 MIT 许可，见该目录下的 `LICENSE`。
