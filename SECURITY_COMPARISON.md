# 安全架构对比文档：`4399Start`（原版） vs `Clean4399Launcher v3.3.50`（含 `SafeLaunchGuard`）

本文档基于对原版 `4399Start` 二进制文件（`4399.exe`、`data/4399Main.exe`、`data/lib/gameSpeed.dll`、`data/lib/speedhack.dll`）的静态与脱壳分析，以及新版 `Clean4399Launcher v3.3.50` 与纯净跳板 `SafeLaunchGuard.exe` 原生 C++17 源码的架构审计，逐项对比两者在底层技术栈、Flash 隔离机制、进程清场能力与反作弊兼容性上的差异。

---

## 一、核心安全架构逐项对比

| 对比维度 | 原版 `4399Start` | 新版 `Clean4399Launcher v3.3.50` + `SafeLaunchGuard` | 安全与兼容性影响说明 |
| :--- | :--- | :--- | :--- |
| **编译器与开发语言** | **易语言（EPL）** 编译（含 `EPL` 运行时与 VC++ 链接器特征），闭源不可审计 | **标准 C++17 + 原生 Win32 API**（支持 MinGW-w64 `i686` / MSVC 编译），主程序与跳板源码全部公开可自行编译 | 易语言生成的二进制模板长期被灰黑产外挂复用，杀软静态特征库命中率极高；标准 C++17 原生程序结构规范、透明可控 |
| **加壳与混淆** | `4399.exe`、`4399Main.exe`、`gameSpeed.dll` **全部使用 UPX 加壳**（存在 `UPX0`/`UPX1`/`UPX!` 节区） | **完全无壳、无压缩、无代码混淆**，标准 PE 节区结构，并附带 `tools/verify_clean_pe.py` 自动化 PE 纯净度审计 | UPX 加壳会掩盖真实导入表并触发启发式扫描警报，许多反作弊系统会对运行中或磁盘上的加壳可执行文件提高风控等级 |
| **Cheat Engine `speedhack.dll`** | **直接捆绑原版 Cheat Engine `speedhack.dll`**（181 KB）及封装库 `gameSpeed.dll`，导出并调用 `speedhackversion_GetTickCount`、`speedhackversion_QueryPerformanceCounter` 进行时间轴 Hook 变速 | **彻底移除** Cheat Engine `speedhack.dll`、`gameSpeed.dll`、Inline Hook 与一切跨进程注入；内置可选变速仅在用户主动选择非 1.0x 倍速时，对当前进程内私有 `Flash.ocx` 执行可还原的 IAT 时钟缩放（默认 1.0x 不启用，重置或退出时自动还原） | `speedhack.dll` 是全球知名内存修改器 Cheat Engine 的核心组件，属于反作弊系统（含《永劫无间》NEAC）的**高危黑名单特征**，仅存在于进程上下文或加载记录中即可能引发弹窗拦截甚至账号封禁风险 |
| **内嵌 `ESPI11.dll`** | `4399.exe` 与 `4399Main.exe` 内部均嵌入 `ESPI11.dll`（易语言扩展支持库/插件模块），运行时动态释放或加载 | **彻底移除**，零第三方闭源 DLL 依赖，仅调用 Windows 系统自带标准 DLL（`user32`、`wininet`、`winhttp`、`crypt32`、`ole32` 等） | 运行时释放/内存加载未知 DLL 属于典型的 Dropper / 注入行为特征，极易被 EDR 与行为监控引擎拦截 |
| **`mimalloc` Hook / 内存分配器拦截** | 运行时依赖或引入非标准内存分配器 Hook（如 `mimalloc` 重定向/补丁机制），存在对标准堆函数（`malloc`/`free`/CRT 堆）的底层劫持风险 | **零内存分配器 Hook、零 Inline Hook**，完全使用系统原生 Win32 堆与标准 C++ 运行库（仅内置可选变速在用户显式选择非 1.0x 倍速时，对进程内私有 `Flash.ocx` 执行可还原的 IAT 时钟缩放，默认 1.0x 不启用） | 彻底移除内存分配器劫持、Inline Hook 与任何跨进程 API 拦截；可选的进程内私有 `Flash.ocx` IAT 时钟缩放默认不启用、作用域严格受限且重置/退出时自动还原 |
| **UAC 权限要求** | 清单文件强制声明 `level="requireAdministrator"`，每次启动都必须以**管理员权限**运行 | 主程序与跳板清单文件均严格声明 `level="asInvoker"`，全程以**普通用户权限**运行，永不索取 UAC 提权 | 网页游戏启动器完全不需要管理员权限；强制提权不仅违背最小权限原则，还会让反作弊驱动将其视为具备高危越权能力的进程 |
| **私有免注册 Flash 隔离（自 v2.1.0 引入）** | 依赖系统全局安装 Flash Player（常伴随 Flash 中心、`FlashHelperService` 常驻后台服务、全局注册表写入与管理员安装），或直接污染系统组件 | **进程内 COM + 会话级临时 `HKCU` 私有隔离**：将单文件 32 位 `Flash.ocx` 放入 `data\flash\`，通过进程内 `CoRegisterClassObject` 配合会话级临时 `HKCU` 注册键私有加载 `{D27CDB6E-AE6D-11CF-96B8-444553540000}`；**零 `HKLM` 写入、无需管理员权限、零系统安装、零后台服务**，退出时通过跨进程锁自动清理临时键并卸载控件 | 既彻底摆脱“Flash 中心”广告弹窗与系统级后台常驻服务，又保留 100% 原生 Flash ActiveX 内核（不用 Ruffle 模拟器），完整保护《造梦西游》《爆枪突击》等游戏的账号登录与云存档 |
| **SafeLaunchGuard 作业对象跳板清场（自 v2.1.0 引入）** | 无进程树隔离与自动清场机制，游戏退出后可能残留子进程、临时文件；可执行文件与高危 DLL 长期暴露在磁盘上 | **Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `JOB_OBJECT_LIMIT_BREAKAWAY_OK`）+ 多窗口孤儿巡检 + 会话级 `TEMP`/`TMP` 隔离 + 可选冷存储（`--pack` 生成 `launcher.pkg` 并支持安全退出自动回写与桌面图标持久化）**：主进程退出后通过 `JOBOBJECT_BASIC_PROCESS_ID_LIST` 与可见窗口巡检等待独立游戏窗口自然关闭，无可见窗残留孤儿进程自动宽限收口，Job 连续查询异常时主动终止并排空，确保零后台残留；用户显式打开的外部论坛浏览器（4399 论坛、搜索、Edge 独立模式，已加固安全工作目录、参数引号与 NTFS ADS/8.3 短名及尾部点号黑名单校验）与资源管理器目录按需 Breakaway 脱出作业并还原原始临时目录环境而不被误杀；随后在三端统一抽离至 `src/cross_il_mutex.h` 的跨 IL SDDL 互斥锁保护下（同时对新建会话目录加锁防并发清扫误删），经句柄级防 TOCTOU 只读属性清除递归删除会话临时目录，并按枚举/删除独立耗时预算精准清理 `4399.com` 等 4399 官方关联域名的临时缓存；冷存储模式下平时磁盘零明文 `Flash.ocx` | 彻底杜绝“关了游戏仍有后台残留进程、跳板卡死或临时文件泄漏”的隐患，同时保障退出启动器时不会误杀用户外部浏览器；配合 `--pack` 冷存储自动回写与图标持久化，兼顾日常易用与玩完即焚、零残留，从磁盘与进程双重维度避免打《永劫无间》时被杀软或反作弊误扫 |
| **本地账号加密方式** | 采用**硬编码密钥的 RC4** 算法加密账号信息 | 采用 **Windows 原生 DPAPI**（`CryptProtectData` / `CryptUnprotectData`，绑定当前 Windows 登录用户上下文），密文保存于 `%APPDATA%\Clean4399Launcher\vault.dat` | 硬编码 RC4 属于不安全弱加密，任何获取配置文件与程序的人均可直接解密明文密码；Windows DPAPI 依赖系统级用户凭证保护，跨机器或跨用户无法直接离线解密 |
| **缓存清理方式** | 调用 `rundll32.exe InetCpl.cpl,ClearMyTracksByProcess` 执行系统级全局清理 | 调用 WinINet 原生枚举 API（`FindFirstUrlCacheEntryW` / `DeleteUrlCacheEntryW`），**仅清理 URL 属于 `4399.com` 等 4399 官方关联域名的临时缓存**，显式跳过 `COOKIE_CACHE_ENTRY` 与 `URLHISTORY_CACHE_ENTRY` 并拆分枚举与删除独立耗时预算上限，经 `src/cross_il_mutex.h` 统一跨 IL SDDL 清理互斥锁同步后由跳板退出时自动触发 | 原版全局清理会无差别波及系统 IE/WinINet 其他站点的缓存、Cookie 或历史记录；新版精准限定在 `4399.com` 等 4399 官方关联域名的临时缓存范围，安全且无副作用 |
| **对《永劫无间》反作弊（NEAC）及杀软的影响** | **极高风险**：UPX 壳 + 易语言 + `speedhack.dll`（Cheat Engine 特征）+ `ESPI11.dll` + 管理员提权，极易触发 Windows Defender / 火绒 / 360 报毒，或在《永劫无间》环境下引发**环境异常、强退、警告甚至误封风险** | **纯净无冲突**：无壳、无 Inline Hook、无 Cheat Engine `speedhack.dll` 及跨进程注入、无第三方 DLL、普通用户权限（可选变速默认 1.0x 不启用，仅手动调速时对进程内私有 `Flash.ocx` 执行可还原 IAT 时钟缩放并随退出自动还原），且配合跳板作业对象清场与冷存储隔离，**游玩结束后进程树与临时目录零残留，可与《永劫无间》NEAC 反作弊及主流杀软长期安全共存** | 从二进制特征、系统权限、运行期生命周期与磁盘落盘状态四个层面彻底消除风控隐患，无需为了玩 4399 小游戏而担心大型网游账号安全 |

---

## 二、为什么原版容易与《永劫无间》反作弊冲突？

《永劫无间》搭载网易 **NEAC Protect** 内核级反作弊系统，这类现代反作弊驱动不仅监控游戏自身进程，还会对系统运行环境进行安全态势评估，重点检测以下几类高危信号：

1. **Cheat Engine 相关模块（致命风险）**：原版自带的 `speedhack.dll` 直接源自 Cheat Engine，内部包含明确的 `Cheat Engine` 字符串及 `speedhackversion_GetTickCount`、`speedhackversion_QueryPerformanceCounter` 变速导出函数。一旦被反作弊扫描到文件特征、加载痕迹或时钟 Hook 行为，极易被判定为“存在变速外挂环境”。
2. **管理员权限 + 加壳 + 易语言特征**：具备 `requireAdministrator` 权限的 UPX 加壳易语言程序，与大量市面上常见的游戏辅助/修改器在静态签名和权限模型上高度重合，极易被风控策略标记为可疑进程。
3. **动态释放 DLL 与底层 Hook**：内嵌 `ESPI11.dll` 和非标准内存 Hook 行为会触发内核回调（如镜像加载监控与内存完整性检查）的异常告警。
4. **常驻后台与残留进程风险**：缺乏进程树约束的传统启动器或系统级 Flash 安装包（如 `FlashHelperService`），往往在关闭游戏后仍留有后台守护服务或未释放的组件，增加系统环境复杂度与误报面。

---

## 三、v3.3.50 专项安全架构解析

### 1. 私有免注册 Flash 隔离（`src/flash_isolator.h`）

传统玩 4399 Flash 游戏往往面临两难：安装系统级 Flash 容易带入“Flash 中心”后台服务与全局安全暴露；改用 Ruffle 模拟器又容易导致《造梦西游》《爆枪突击》等依赖原生 ActionScript / 4399 账号态的游戏出现画面异常或云存档丢失。

Clean4399Launcher（自 v2.1.0 引入并在 v3.3.50 持续加固）采用 **进程内 `CoRegisterClassObject` + 会话级临时 `HKCU` 注册键** 解决这一矛盾：
- **私有加载边界**：启动器自动扫描 `data\flash\` 下的单文件 32 位 `Flash.ocx`（或 `Flash32_*.ocx`），通过进程内 `CoRegisterClassObject` 配合会话级临时 `HKCU` 注册键加载 Shockwave Flash 类厂（CLSID `{D27CDB6E-AE6D-11CF-96B8-444553540000}`）。
- **零 `HKLM` 写入与零服务污染**：全程不写入 `HKLM` 系统级注册表、无需管理员权限，不向 `C:\Windows\SysWOW64` 复制任何文件，不注册任何 Windows 服务；仅在运行期写入会话级临时 `HKCU` 注册键以供 IE ActiveX 宿主解析控件。
- **Stage3D 运行时看门狗与 `Ctrl+Shift+R` 错位修复**：针对高 DPI 缩放与窗口尺寸变更下的 Flash/Stage3D 画面偏移，宿主内建轻量级 ES5 运行时看门狗（支持稳态退避并过滤原生 `<object><embed>` 嵌套回退节点以降低挂机轮询开销）自动校正舞台边界，全屏切换期间合并为单次视口重排并修复跨屏异构 DPI 全屏退出竞态，异步解析失败弹窗过滤倍速浮窗与隐藏弹窗 owner，提供 `Ctrl+Shift+R` 一键强制复位重排（全程在自有浏览器宿主内通过标准 DOM/Win32 API 完成，零底层渲染 Hook）。
- **退出自动清理与多实例平滑交接**：程序关闭时主动撤销私有 COM 类厂、在三端统一抽离至 `src/cross_il_mutex.h` 的跨 IL SDDL 互斥锁保护下清理会话级临时 `HKCU` 注册键并卸载 OCX 模块；多实例按先启先退（FIFO）顺序退出时，若检测到 `HKCU` 仍指向即将销毁的自身会话 OCX，则自动平滑交接至同级存活会话的 OCX，避免其他运行中实例注册表悬空；冷存储回写窗口内自动短路探活以杜绝新实例 `HKCU` 悬空，冷存储目录提示统一经 UI 重入守卫弹窗收口（隔离层严守无弹窗契约）。

### 2. SafeLaunchGuard 作业对象跳板清场（`guard/`）

自 v2.1.0 起引入并在 v3.3.50 持续加固的轻量级纯净跳板 **`SafeLaunchGuard.exe`**，以“最小生命周期 + 强隔离清场”为目标包装主程序运行：
- **Windows Job Object 强约束、多窗口孤儿巡检与 Breakaway 脱壳**：创建作业对象并启用 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 与 `JOB_OBJECT_LIMIT_BREAKAWAY_OK`，默认将主启动器及其派生的多窗口游戏进程树（`--play`）纳入同一作业对象。主启动器退出后，跳板通过 `JOBOBJECT_BASIC_PROCESS_ID_LIST` 配合可见窗口巡检持续等待活跃游戏窗自然关闭；一旦全部可见窗口关闭（即便残留无界面孤儿进程，也会在短宽限倒计时后自动触发收口，Job 状态连续查询失败时亦主动终止并排空作业），作业句柄关闭时由 Windows 内核保证**作业内的启动器与游戏进程树瞬间清零**，绝无后台孤儿进程或跳板永久滞留；同时对用户显式打开的外部浏览器（优先调用 `AssocQueryStringW` 解析 Win11 真实默认浏览器命令行，并加固安全工作目录、参数引号边界与 NTFS ADS/8.3 短名及尾部点号黑名单校验，支持 4399 论坛、搜索、Edge 独立模式）与资源管理器目录启用 `CREATE_BREAKAWAY_FROM_JOB` 并还原原始 `TEMP`/`TMP` 环境，既不锁定会话临时目录，也确保退出启动器时绝不误杀用户外部浏览器。
- **会话级临时目录隔离**：每次启动均在清扫互斥锁保护下创建独立的会话临时目录并立即落盘 `.session.lock`（防并发清扫误删），将子进程环境的 `TEMP` 与 `TMP` 重定向至该目录；退出后由 `session_cleaner` 在统一抽离至 `src/cross_il_mutex.h` 的跨 IL SDDL 互斥锁保护下，通过句柄级防 TOCTOU 只读属性清除递归清空该临时目录，并按枚举与删除独立耗时预算定向清理 `4399.com` 等 4399 官方关联域名的 WinINet 临时缓存条目。
- **可选冷存储模式（`--pack`）、图标持久化与安全退出自动回写**：通过纯 C++ 二进制容器将启动器与私有 `Flash.ocx` 封装为 `launcher.pkg`（不依赖 PowerShell 或第三方解压缩工具）。游戏运行时按需解包到会话临时目录；冷存储下创建桌面快捷方式时自动将 `.ico` 图标持久化至 `%APPDATA%\Clean4399Launcher\shortcut_icons\`（避免会话清理后快捷方式失图）；会话正常退出且包基线未冲突时，跳板自动通过三端统一抽离至 `src/cross_il_mutex.h` 的跨 IL SDDL 互斥锁（防 High/Medium-IL 双锁分裂、末次重试回退一致并统一超时预算）与原子替换将变更后的数据安全回写至 `launcher.pkg`（修复孤儿临时文件清理权限，异常退出拦截严格限定主进程 PID，不因辅助子进程异常误丢用户数据；JSON 校验自动兼容历史 GBK/CP936 编码 `data.json`；`--silent` 静默模式下写回异常仅记日志、不弹出阻塞式对话框），随后立即递归删除整个解包目录。玩家在不玩 4399、开启《永劫无间》等竞技游戏时，磁盘上不暴露明文 `Flash.ocx`，内存中零残留进程，将杀软与反作弊误扫概率降至最低。
- **安全边界说明**：`SafeLaunchGuard.exe` 的设计定位是**进程生命周期托管与冷存储/会话清理跳板**，而非操作系统级强隔离沙箱。当前采用 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）实现进程树彻底收口与临时会话/冷存储回收，运行在当前用户的 **Medium IL** 标准令牌下，并有意保留 `JOB_OBJECT_LIMIT_BREAKAWAY_OK`，以兼容通过系统默认浏览器打开外部链接、读写当前用户 `%APPDATA%` 下的 DPAPI 凭据库与快捷方式图标，以及管理会话级临时 `HKCU` Flash 隔离键（不强行施加 Restricted Token / Low IL 或破坏正常交互的 UI 限制）。

### 3. v3.3.50 全仓安全与稳定性深度加固摘要

本版围绕凭据存储、Flash 隔离、IAT 变速、冷存储回写与核心边界完成新一轮纵深加固：

- **凭据保险箱与核心边界加固（`src/credential_store.cpp`、`src/config.cpp`、`src/cross_il_mutex.h`、`src/browser_host.cpp`）**：补强 DPAPI 凭据库路径与重解析点校验、共享冲突重试、剪贴板自动清除与敏感内存擦除，并为 `SaveAccountsLocked` 临时凭据文件句柄补齐 `FILE_READ_ATTRIBUTES` 权限，确保 `VerifyRegularDiskFileHandle`（`GetFileInformationByHandle`）在 Windows NT 内核下稳定通过；同步加固跨 IL 互斥锁、目录合并基线、CLI URL 校验、JSON 节点上限与 `ScopedComPtr::Reset` COM 引用释放。
- **Flash 隔离、IAT 变速、冷存储与 PE 审计加固（`src/flash_isolator.cpp`、`src/time_scale.cpp`、`guard/`、`tools/verify_clean_pe.py`）**：加固 COM 线程校验、重入关闭、注册表锁回滚及 OCX/锁文件重解析点检查；变速模块在 IAT 解引用前经 `VirtualQuery` 校验 PE 内存区间合法性；冷存储回写校验核心二进制 SHA-256、锚定文件/目录物理路径，并增强 PE 证书与 RWX 节区自动化审计。

### 4. v3.3.49 第 52 轮 0 严重/0 高危/0 中危审查后 3 项低危全收口摘要

本版针对第 52 轮全仓只读审查（0 严重 / 0 高危 / 0 中危）检出的 **3 项低危边角项**完成全量收口：

- **启动解析回写失败对称回滚（`src/launcher_ui.cpp`，1 项低危）**：`WM_APP_LAUNCH_RESOLVED` 在 `SaveGameCatalog` 失败时对称回滚内存中的 `it->second.src`，消除与磁盘 RMW 基线的状态漂移。
- **未创建子目录长路径回溯展开与回退浏览器黑名单统一（`src/game_tools.cpp`，2 项低危）**：`NormalizePathForPrefixCompare` 对未创建子目录向上回溯至最长已存在父目录展开 `GetLongPathNameW` 并在 `IsPathUnderTempDirectory` 允许目录相等判定，防 8.3 短路径绕过临时目录检测；抽取 `IsAllowedBrowserExecutablePath` 统一 `QueryAppPathExecutable`、默认浏览器与 `src/game_resolver.cpp` Edge App 启动链的系统解释器黑名单纵深防御。

### 5. v3.3.48 第 51 轮 0 严重/0 高危审查后 3 项历史深层边界全收口摘要

本版针对第 51 轮全仓只读审查（0 严重 / 0 高危）检出的 **1 项中危与 2 项低危历史深层边界**完成全量收口：

- **游戏目录无基线合并与冲突重排收口（`src/config.cpp`，1 项中危 + 1 项低危）**：`LoadGameCatalog` 在文件缺失时写入空基线，`SaveGameCatalogLocked` 在无基线时仍执行 RMW 三向合并与 `read_error` 读错保护，消除多实例首次建档并发覆盖；`MergeGameCatalog` 冲突 ID 重排时同步重映射 `disk.last_selected_id`，避免焦点错指。
- **变速回滚栈化零堆分配收口（`src/time_scale.cpp`，1 项低危）**：`deferred_frees` 改用栈上定长 `noexcept` `DeferredModuleList` 并复用已 pin 模块，彻底消除 OOM 回滚路径堆分配与持锁 `FreeLibrary` 风险。

### 6. v3.3.47 第 50 轮 0 严重/0 高危审查后 4 项历史深层边界全收口摘要

本版针对第 50 轮全仓只读审查（0 严重 / 0 高危）检出的 **1 项中危与 3 项低危历史深层边界**（及 3 项 `game_tools.cpp` 结构优化）完成全量收口：

- **会话目录物理路径锚定与设备前缀对称剥离（1 项中危 + 1 项低危）**：会话目录递归与根目录删除全程锚定已锁定物理路径 `root_final`/`child_final`，彻底消除祖先联接点 TOCTOU；`NormalizeCanonicalPath` 对称剥离 `\\.\UNC\` 与 `\\.\X:\` 前缀。
- **Flash 会话锁复核、变速 OOM RAII 守卫与外部工具边界收口（2 项低危 + 3 项结构优化）**：`InitPrivateFlash`/`InitSessionIeFeatures` 锁外补采 `.launcher.lock` 后复核活跃计数防卸载滞留；`time_scale.cpp` 为 `g_restoring` 与 `deferred_frees` 补齐 RAII 守卫且 `RestoreLocked` 原地压缩零堆分配；收口 `game_tools.cpp` 注册表读串复用、`USERPROFILE` 动态缓冲与安全工作目录绝对路径校验。

---

## 四、新版 `Clean4399Launcher` 的安全设计红线

为了确保在任何竞技网游与安全软件环境下均保持绝对“清白”，新版严格遵守以下工程红线：

1. **只迁移纯静态数据**：从原版仅复制 `data.json`、`recovery.json` 以及 `icon/` 下的 15 个 `.ico` 静态图标，**零继承**原版任何 `.exe` 或 `.dll` 文件。
2. **零 Inline Hook / 零跨进程注入 / 零全局钩子**：彻底移除 Cheat Engine `speedhack.dll`、Inline Hook 与一切跨进程注入；所有功能（窗口宿主、静音、内存整理、截图、缓存清理、作业对象托管）均严格限定在自身进程树与窗口句柄内完成，不调用 `OpenProcess`（针对外部进程）、`WriteProcessMemory`、`CreateRemoteThread`、`SetWindowsHookEx` 等任何跨进程注入或全局钩子 API；内置可选变速仅在用户显式选择非 1.0x 倍速时，对进程内私有 `Flash.ocx` 执行可还原的 IAT 时钟缩放（默认 1.0x 不启用，重置或退出时自动还原）。
3. **最小权限与最小网络面**：跳板与主程序均以 `asInvoker` 普通权限运行；网络请求仅通过系统 `WinHTTP` 访问 4399 官方页面解析游戏元数据，不连接任何第三方遥测、更新服务器或广告域名。
4. **完全开源、可复现构建**：用户可随时审查 `src/` 与 `guard/` 下的全部源码，并在本地通过 `build.bat` 重新编译，配合 `tools/verify_clean_pe.py` 验证每一个字节的纯净度。
