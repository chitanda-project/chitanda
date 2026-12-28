# Chitanda stream 自动健康检查分流

Stable 和 Alpha 在构建 Mihomo 时都通过 `scripts/inject-mihomo.py` 注入此功能。直接使用已集成的核心，无需再应用独立 OpenClash 补丁。

## 启用条件

Linux 上使用 Chitanda 的 `transport: stream`、默认拨号器且未配置节点或全局路由标记时，核心在自动检查前检测本地 `/var/run/ecmp-optimizer/status.json`。若文件存在，自动 TCP 检查使用套接字标记 `0x45434843`。请为此功能保留该标记，并使用[支持分流的 ECMPilot](https://github.com/violetaini/ECMPilot/commit/1549a24727e4108c0cb873646575bb429b7285fe)。ECMPilot 只对已管理的 IPv4 TCP 目标处理该标记。

定时、节点更新和故障触发的检查使用普通 NAT。它们仍会产生网络流量，延迟反映普通路径的表现。手动测速、业务连接、复用传输、链式代理和显式路由策略保持原有行为。状态文件不存在或没有设置标记的权限时，核心沿用常规拨号。

## 验证

在正被自动检查且没有用户流量的目标上，查看状态文件中相应的 `health_bypass`、`issued`、`new_60s`。自动检查应只增加第一项。随后手动测速，在库存充足的情况下，`issued` 应增加。测试时留意 `lazy` 设置，未使用的组可能暂停检查。
