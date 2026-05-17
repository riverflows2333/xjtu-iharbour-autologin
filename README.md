# xjtu-iharbour-autologin

XJTU 创新港校园网自动登录与在线监测工具，使用 Rust 编写。

## 功能

- **`auth`** — 立即发起一次认证登录，自动探测本机 IP 与 MAC（超限时会进入交互式踢设备流程）
- **`list`** — 列出当前账号下所有在线设备
- **`logout`** — 按 MAC 地址踢指定设备下线
- **`monitor`** — 持续监测网络在线状态，断线后自动重连
- **`decrypt`** — 解密服务器返回的 hex 密文（调试用）

## 构建

### 环境要求

- Rust 1.80+（推荐通过 [rustup](https://rustup.rs) 安装）

### 本地构建

```bash
# Debug 构建
cargo build

# Release 构建（体积最小，推荐部署使用）
cargo build --release
```

编译产物位于 `target/release/xjtu-login`（Windows 下为 `xjtu-login.exe`）。

### 交叉编译到 OpenWrt

```bash
cargo install cross

# 常见 OpenWrt 软路由目标（按实际架构选择）
cross build --target aarch64-unknown-linux-musl --release
cross build --target x86_64-unknown-linux-musl  --release
# mipsel架构构建方式较特殊，需要安装nightly版本的rust toolchain：
cross +nightly build --release --target mipsel-unknown-linux-musl -Z build-std
```

## 使用方法

### 配置文件

程序会优先使用命令行参数；如果没有传入用户名、密码或设备名等，则回退到用户配置文件。

默认配置路径：

- Windows: `%APPDATA%\xjtu-login\config.toml`
- 其他系统: `~/.config/xjtu-login/config.toml`

配置查找优先级（从高到低）：

1. 命令行通过 `-c/--config` 指定的配置文件路径
2. 可执行文件同目录下的 `config.toml`
3. 用户配置目录（上面列出的路径）

程序启动时会在命令行中打印实际使用的配置文件路径（若有）。

示例：

```bash
# 使用指定配置文件
xjtu-login -c /etc/xjtu-login/config.toml auth
# 或在子命令之后
xjtu-login auth -c /etc/xjtu-login/config.toml
```

示例配置：

```toml
[account]
username = "3xxxxxxxxx"
password = "xxxx"

[current]
device = "labpc"

[devices.labpc]
mac = "auto"
ip = "auto"

[devices.workpc]
mac = "xxxxxxxxxxx"
ip = "xxxxxx"

[devices.phone]
mac = "xxxxxxxxxxx"
ip = "xxxxxx"

[auth]
nasip = "10.6.33.9"
```

**配置项说明：**

- **`[account].username`**: 学号（不含 `@xjtu`）；可选，未通过命令行提供时从这里读取。
- **`[account].password`**: 密码；可选，未通过命令行提供时从这里读取。
- **`[current].device`**: 当前使用的设备名；可选，程序会优先使用它去匹配 `[devices.<name>]`。
- **`[devices.<name>].ip`**: 固定 IP，或写成 `auto` 让程序自动探测；可选。
- **`[devices.<name>].mac`**: 固定 MAC，或写成 `auto` 让程序自动探测；可选。
- **`[auth].nasip`**: NAS 设备 IP；可选，若未提供将使用内置默认值或命令行参数覆盖。

注意：配置文件中的字段都是可选的，命令行参数优先级更高。

### `auth` — 立即认证

```bash
xjtu-login auth [--device <设备名>] [--username <学号>] [--password <密码>] [--name <连接显示名>]
```

**选项：**

| 参数 | 默认值 | 说明 |
| ------ | -------- | ------ |
| `-d，--device` | `[current].device` / 主机名 | 选择设备配置（对应 `[devices.<name>]`，包含 ip/mac/name）。若不指定，则使用本机：ip/mac 自动探测，name 从系统主机名获取。 |
| `-u, --username` | 必填（或在配置文件中提供） | 学号，不含 `@xjtu` 后缀 |
| `-p, --password` | 必填（或在配置文件中提供） | 密码 |
| `-n, --name` | 设备名（显示名覆盖） | 显示连接名称（写入 `deviceType`，仅覆盖显示名，不会改变 ip/mac 的选择） |
| `--user-ip` | 自动探测 | 本机 IP，优先匹配 `10.180~10.184` 网段；不传则自动探测 |
| `--mac` | 自动探测 | 本机 MAC 地址（格式 `aa:bb:cc:dd:ee:ff`）；不传则自动探测 |
| `--nasip` | 配置文件 / 内置默认值 | NAS 设备 IP |
| `--portal-url` | 命令行参数 / 内置默认值 | Portal API 地址 |
| `--dry-run` | — | 仅打印明文与密文 payload，不发送请求 |

**示例：**

```bash
# 自动探测 IP/MAC，直接认证
xjtu-login auth -u 1234567890 -p mypassword

# 指定要使用的设备配置
xjtu-login auth --device labpc -u 1234567890 -p mypassword

# 指定显示连接名称
xjtu-login auth -u 1234567890 -p mypassword -n WorkPC

# 手动指定 IP 与 MAC
xjtu-login auth -u 1234567890 -p mypassword --user-ip 10.181.10.5 --mac f2:ad:66:23:81:2d

# 仅预览 payload，不发送请求
xjtu-login auth -u 1234567890 -p mypassword --dry-run
```

---

### `monitor` — 持续监测

```bash
xjtu-login monitor [--username <学号>] [--password <密码>] [选项]
```

**选项：**

| 参数 | 默认值 | 说明 |
| ------ | -------- | ------ |
| `-u, --username` | 可选（或在配置文件中提供） | 提供则断线时自动重连 |
| `-p, --password` | 可选（或在配置文件中提供） | 同上 |
| `-n, --name` | 设备名（显示名覆盖） | 显示连接名称（写入 `deviceType`，仅覆盖显示名，不会改变 ip/mac 的选择） |
| `--interval` | `30` | 检测间隔（秒） |
| `--count` | 无限 | 最多检测次数 |
| `--user-ip` | 自动探测 | 本机 IP，作用同 `auth`；不传则自动探测 |
| `--mac` | 自动探测 | 本机 MAC 地址，作用同 `auth`；不传则自动探测 |
| `--nasip` | 配置文件 / 内置默认值 | 同 `auth` |
| `--portal-url` | 命令行参数 / 内置默认值 | 同 `auth` |

**示例：**

```bash
# 每 60 秒检测一次，断线自动重连
xjtu-login monitor -u 1234567890 -p mypassword --interval 60

# 仅监测，不自动重连，检测 5 次后退出
xjtu-login monitor --count 5 --interval 10

# 在 OpenWrt 上后台运行
xjtu-login monitor -u 1234567890 -p mypassword --interval 30 &
```

---

### `list` — 列出在线设备

```bash
xjtu-login list [--username <学号>] [--password <密码>]
```

**选项：**

| 参数 | 默认值 | 说明 |
| ------ | -------- | ------ |
| `-u, --username` | 必填（或在配置文件中提供） | 学号 |
| `-p, --password` | 必填（或在配置文件中提供） | 密码 |
| `-n, --name` | 设备名（显示名覆盖） | 显示连接名称（写入 `deviceType`，仅覆盖显示名，不会改变 ip/mac 的选择） |
| `--user-ip` | 自动探测 | 本机 IP，作用同 `auth`；不传则自动探测 |
| `--mac` | 自动探测 | 本机 MAC 地址，作用同 `auth`；不传则自动探测 |
| `--nasip` | 配置文件 / 内置默认值 | 同 `auth` |
| `--portal-url` | 命令行参数 / 内置默认值 | 同 `auth` |

工具会先认证获取 token，再查询在线设备列表，以表格形式展示设备类型、IP、MAC、NAS IP 和上线时间。

**示例：**

```bash
xjtu-login list -u 1234567890 -p mypassword
```

---

### `logout` — 登出指定设备

```bash
xjtu-login logout [--device <设备名>] [--username <学号>] [--password <密码>] [--target-mac <MAC地址>]
```

**选项：**

| 参数 | 默认值 | 说明 |
| ------ | -------- | ------ |
| `-d, --device` | `[current].device` / 主机名 | 选择设备配置（对应 `[devices.<name>]`，包含 ip/mac/name）。若不指定，则使用本机：ip/mac 自动探测，name 从系统主机名获取。 |
| `-u, --username` | 必填（或在配置文件中提供） | 学号 |
| `-p, --password` | 必填（或在配置文件中提供） | 密码 |
| `-n, --name` | 设备名（显示名覆盖） | 显示连接名称（写入 `deviceType`，仅覆盖显示名，不会改变 ip/mac 的选择） |
| `-m, --target-mac` | （可选） | 要踢下线的设备 MAC，支持 `:` 或 `-` 分隔；如果显式传入，会优先使用该值 |
| `--user-ip` | 自动探测 | 本机 IP，作用同 `auth`；不传则自动探测 |
| `--mac` | 自动探测 | 本机 MAC 地址，作用同 `auth`；不传则自动探测 |
| `--nasip` | 配置文件 / 内置默认值 | 同 `auth` |
| `--portal-url` | 命令行参数 / 内置默认值 | 同 `auth` |

工具会自动认证 → 查询在线设备 → 按 MAC 匹配 → 发送登出请求。若显式传入 `-m/--target-mac`，会优先使用该值；否则才会尝试使用 `--device` 对应配置里的 `mac`。

**示例：**

```bash
# 先用 list 查看在线设备的 MAC
xjtu-login list -u 1234567890 -p mypassword

# 踢指定设备下线
xjtu-login logout -u 1234567890 -p mypassword -m f2:ad:66:23:81:2d

# 或者按配置中的设备 mac 踢下线
xjtu-login logout --device labpc -u 1234567890 -p mypassword
```

---

### `decrypt` — 解密响应（调试）

```bash
xjtu-login decrypt <hex字符串>
```

**示例：**

```bash
xjtu-login decrypt d6eeef71f42c5e7f48a8aee242df00ea...
```

---

## License

[MIT](LICENSE)
