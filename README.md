# xjtu-iharbour-autologin

xjtu创新港校园网自动登录与在线监测工具，使用 Rust 编写。

## 功能

- **`auth`** — 立即发起一次认证登录，自动探测本机 IP 与 MAC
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

### `auth` — 立即认证

```bash
xjtu-login auth --username <学号> --password <密码> [--name <设备名>]
```

**选项：**

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-u, --username` | （必填） | 学号，不含 `@xjtu` 后缀 |
| `-p, --password` | （必填） | 密码 |
| `-n, --name` | 主机名（失败时回退 `pc`） | 不传则自动读取当前主机名 |
| `--user-ip` | 自动探测 | 本机 IP，优先匹配 `10.180~10.184` 网段 |
| `--mac` | 自动探测 | 本机 MAC 地址（格式 `aa:bb:cc:dd:ee:ff`） |
| `--nasip` | `10.6.33.9` | NAS 设备 IP |
| `--portal-url` | 内置默认值 | Portal API 地址 |
| `--dry-run` | — | 仅打印明文与密文 payload，不发送请求 |

**示例：**

```bash
# 自动探测 IP/MAC，直接认证
xjtu-login auth -u 1234567890 -p mypassword

# 指定设备名称
xjtu-login auth -u 1234567890 -p mypassword -n WorkPC

# 手动指定 IP 与 MAC
xjtu-login auth -u 1234567890 -p mypassword --user-ip 10.181.10.5 --mac f2:ad:66:23:81:2d

# 仅预览 payload，不发送请求
xjtu-login auth -u 1234567890 -p mypassword --dry-run
```

---

### `monitor` — 持续监测

```bash
xjtu-login monitor --username <学号> --password <密码> [选项]
```

**选项：**

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-u, --username` | 可选 | 提供则断线时自动重连 |
| `-p, --password` | 可选 | 同上 |
| `--interval` | `30` | 检测间隔（秒） |
| `--count` | 无限 | 最多检测次数 |
| `--user-ip` | 自动探测 | 同 `auth` |
| `--mac` | 自动探测 | 同 `auth` |
| `--nasip` | `10.6.33.9` | 同 `auth` |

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
xjtu-login list --username <学号> --password <密码>
```

**选项：**

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-u, --username` | （必填） | 学号 |
| `-p, --password` | （必填） | 密码 |
| `--user-ip` | 自动探测 | 同 `auth` |
| `--mac` | 自动探测 | 同 `auth` |
| `--nasip` | `10.6.33.9` | 同 `auth` |
| `--portal-url` | 内置默认值 | 同 `auth` |

工具会先认证获取 token，再查询在线设备列表，以表格形式展示设备类型、IP、MAC、NAS IP 和上线时间。

**示例：**

```bash
xjtu-login list -u 1234567890 -p mypassword
```

---

### `logout` — 登出指定设备

```bash
xjtu-login logout --username <学号> --password <密码> --target-mac <MAC地址>
```

**选项：**

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-u, --username` | （必填） | 学号 |
| `-p, --password` | （必填） | 密码 |
| `-m, --target-mac` | （必填） | 要踢下线的设备 MAC，支持 `:` 或 `-` 分隔 |
| `--user-ip` | 自动探测 | 同 `auth` |
| `--mac` | 自动探测 | 同 `auth` |
| `--nasip` | `10.6.33.9` | 同 `auth` |

工具会自动认证 → 查询在线设备 → 按 MAC 匹配 → 发送登出请求。

**示例：**

```bash
# 先用 list 查看在线设备的 MAC
xjtu-login list -u 1234567890 -p mypassword

# 踢指定设备下线
xjtu-login logout -u 1234567890 -p mypassword -m f2:ad:66:23:81:2d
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
