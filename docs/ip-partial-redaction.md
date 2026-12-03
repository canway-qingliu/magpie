# IP 局部保留与前缀打乱脱敏（Partial IP Masking）

## 概述

magpie 的隐私脱敏（Settings → Privacy）新增了 **IP 局部脱敏（`redactIPPartial`）** 策略，支持同时覆盖**内网 IP**（RFC 1918 私有地址、链路本地 `169.254.0.0/16` / `fe80::/10`、CGNAT `100.64.0.0/10`、IPv6 ULA `fc00::/7`）与**公网 IP**（IPv4/IPv6 全局单播地址）；本机回环地址（`127.0.0.0/8`、`::1`）默认豁免不脱敏。

脱敏时保留尾部若干段/组、随机打乱前缀，使模型仍能识别合法 IP 结构与节点尾号（便于日志、网络与子网排查），同时无法获知真实完整地址；模型回复（含普通文本、SSE 流式跨 Chunk 文本及 Tool Call 参数）会自动无损还原为原始 IP。

---

## 配置项与默认值

### 1. 全局配置（Settings → Privacy / `settings.json` 中的 `redactIPPartial`）

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `enabled` | `bool` | `false` | 是否开启 IP 局部脱敏（默认关闭，不影响现有行为） |
| `scope` | `string` | `"all"` | 作用域：`"all"`（全部）、`"private"`（仅内网）、`"public"`（仅公网） |
| `keepSuffixIPv4` | `int` | `1` | IPv4 保留尾部十进制段数，范围 `0–2` |
| `keepSuffixIPv6` | `int` | `1` | IPv6 保留尾部 16-bit 组数，范围 `0–3` |
| `shufflePrefix` | `bool` | `true` | 是否随机打乱前缀（`false` 时使用安全固定前缀并在碰撞时步进） |

### 2. 自定义规则（Custom Rules / `redactRules`）

支持在 `redact.Rule` 中配置 `action: "mask_ip_partial"`：

```json
{
  "kind": "CORP_IP",
  "action": "mask_ip_partial",
  "scope": "private",
  "keep_suffix_segments": 2,
  "shuffle_prefix": true
}
```

- 可省略 `prefix` / `regex` 以使用内置的 IPv4/IPv6 检测；也可额外提供 `regex` 限定特定匹配模式。

---

## 与现有“公网 IP”开关的优先级与互斥关系

1. **新策略关闭（默认）**：完全兼容原有逻辑，原有 `redactPersonal` + `redactKinds.ip` 仍将公网 IP 替换为 `public-ip-xxxxxxxx`。
2. **新策略开启且作用域覆盖公网（`scope` 为 `"all"` 或 `"public"`）**：**优先执行局部打乱**，自动跳过旧的 `public-ip-xxxxxxxx` 整体替换规则，避免二次覆盖。
3. **新策略开启且仅覆盖内网（`scope: "private"`）**：内网 IP 执行局部打乱；若同时开启了旧的“公网 IP”开关，公网 IP 仍走原有的 `public-ip-xxxxxxxx` 占位符。

---

## 安全约束与已知边界限制

- **纯内存映射**：`original_ip <-> masked_ip` 仅保存在进程内存中（复用 `internal/redact` 的 LRU 映射表），永不落盘。
- **防碰撞与保留段排除**：生成的 IPv4 排除 `0.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`224.0.0.0/4`、`240.0.0.0/4`、`255.255.255.255`；IPv6 强制落在合法全局单播段（`2000::/3` 且排除 `2001:db8::/32`）。生成前会扫描当前请求中所有真实 IP，避免与上下文已有真实 IP 或会话内已生成 IP 冲突（最多重试 64 次；耗尽时由网关熔断返回 `503`，绝不降级发明文）。
- **IPv6 归一化**：经 `netip.ParseAddr` 解析为标准 16 字节后执行保留与打乱，等价写法（如 `2001:DB8::1` 与 `2001:db8::1`）命中同一映射，还原时输出规范压缩小写形式。
- **边界防误伤**：排除版本号（如 `v1.2.3.4`、`version 1.2.3.4`、`Chrome/120.0.6099.109`、`==1.2.3.4`）与长点分数字串（如 `1.2.3.4.5`），同时完整保留 `:port`、`/cidr` 和 `[ipv6]:port`。
- **回环、公共 DNS 与非单播地址**：全作用域跳过本机回环（`127.0.0.0/8`、`::1`）、未指定地址（`0.0.0.0`、`::`）、组播及广播地址；公网作用域额外跳过常见公共 DNS（如 `8.8.8.8`、`1.1.1.1`）。
