# Clean4399Launcher v3.3.50（4399 纯净页游启动器 + SafeLaunchGuard 纯净跳板）

**Clean4399Launcher v3.3.50** 是一款采用原生 Win32 C++17 从零重写的开源 4399 页游启动方案，由 **纯净跳板 `SafeLaunchGuard.exe`** 与 **纯净主程序 `Clean4399Launcher.exe`** 组成。它完整兼容原版 `4399Start` 的游戏列表与图标资源，彻底移除所有加壳、Cheat Engine `speedhack.dll`、Inline Hook、一切跨进程注入与管理员提权，并自 v2.1.0 起引入且在 v3.3.50 持续加固 **Windows Job Object 作业对象清场**、**免注册私有 `Flash.ocx` 进程内隔离** 与 **可选冷存储模式（`--pack`）**，让你在畅玩《造梦西游》《爆枪突击》等 4399 经典页游的同时，与《永劫无间》反作弊（NEAC）及主流杀毒软件和平共存。

---

## 一、v3.3.50 核心特性与设计亮点

1. **双文件架构：平时直接双击 `SafeLaunchGuard.exe` 启动**
   - `SafeLaunchGuard.exe` 作为轻量级纯净跳板，会在启动 `Clean4399Launcher.exe` 前为其建立独立的 **Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `JOB_OBJECT_LIMIT_BREAKAWAY_OK`）** 以及隔离的会话级 `TEMP`/`TMP` 临时目录。
   - **玩完自动彻底清场与多窗口 Job 孤儿巡检**：主启动器退出后，跳板通过 `JOBOBJECT_BASIC_PROCESS_ID_LIST` 配合可见窗口巡检持续等待独立游戏窗口（`--play`）自然关闭；一旦所有可见窗口均已关闭（即使作业内残留无界面孤儿进程，也会在短宽限倒计时后自动收口，Job 状态连续查询异常时亦主动终止并排空作业），跳板即通过作业对象彻底清理作业内的启动器与游戏进程树（绝无后台残留或挂起句柄）；同时通过 `JOB_OBJECT_LIMIT_BREAKAWAY_OK` 与环境还原机制，允许用户显式打开的外部浏览器（优先通过 `AssocQueryStringW` 解析 Win11 真实默认浏览器命令行，并加固安全工作目录、参数引号边界及 NTFS ADS/8.3 短名与尾部点号黑名单校验，支持 4399 论坛、搜索、Edge 独立模式）与资源管理器目录按需 Breakaway 脱出作业并恢复原始 `TEMP`/`TMP`，既不占用会话临时目录，退出启动器时也不会误杀用户外部浏览器；随后在统一抽离至 `src/cross_il_mutex.h` 的跨 IL SDDL 互斥锁保护下（同时对新建会话目录加锁防并发清扫误删），通过句柄级防 TOCTOU 只读属性清除递归清空本次会话的临时目录，并按枚举与删除独立耗时预算精准清理 `4399.com` 等 4399 官方关联域名的 WinINet 临时缓存（不触碰其他网站的 Cookie 与浏览记录）。
2. **免注册私有 `Flash.ocx` 隔离模式（100% 保护云存档，不用 Ruffle 模拟器）**
   - 只需将一份干净的 32 位单文件 `Flash.ocx` 放入 `data\flash\`，启动器即通过进程内 **`CoRegisterClassObject`** 配合会话级临时 **`HKCU`** 注册键在当前进程私有加载 Shockwave Flash（`{D27CDB6E-AE6D-11CF-96B8-444553540000}`）。
   - **零系统污染**：不安装 Flash 中心、不驻留 `FlashHelperService` 后台服务、**零 `HKLM` 写入、无需管理员权限**，仅在运行期写入会话级临时 `HKCU` 键并在退出时通过 `src/cross_il_mutex.h` 统一跨 IL 互斥锁自动清理；多实例按 FIFO 顺序退出时自动将 `HKCU` 注册键平滑交接给存活会话（冷存储回写窗口内探活短路防止悬空），冷存储目录提示统一经 UI 重入保护弹窗收口，避免后启实例控件路径悬空或模态框重入。
   - **100% 保护《造梦西游》《爆枪突击》云存档**：全程使用原生 Flash ActiveX 内核运行，彻底规避 Ruffle 模拟器在老旧 ActionScript、4399 登录态或云存档回写上的兼容性风险。
3. **可选冷存储模式（`SafeLaunchGuard.exe --pack`）：彻底规避打《永劫无间》被误扫**
   - 运行 `SafeLaunchGuard.exe --pack` 可将启动器主体与整个 `data\` 目录（含 `data.json`、图标与 `data\flash\Flash.ocx`）打包为纯 C++ 二进制冷存储容器 `launcher.pkg`（无 PowerShell、无外部压缩工具依赖）。
   - 开启后，磁盘平时只保留干净的 `SafeLaunchGuard.exe` 与 `launcher.pkg`；玩 4399 时按需解包至临时会话目录并在作业对象内运行，期间对游戏列表、设置等数据的修改在正常退出后会自动经三端统一抽离至 `src/cross_il_mutex.h` 的跨 IL SDDL 互斥锁（防 High/Medium-IL 双锁分裂、末次重试回退一致与超时预算统一）与原子替换回写至 `launcher.pkg`（同步修复孤儿临时文件清理权限，异常退出拦截严格限定主进程 PID，兼容历史 GBK 编码 `data.json` 校验，且 `--silent` 静默模式下写回异常仅记日志不弹窗阻塞），创建的桌面快捷方式图标也会自动持久化至 `%APPDATA%\Clean4399Launcher\shortcut_icons\`（不会因临时目录销毁变成白板图标）；随后立刻粉碎整个会话目录——平时打《永劫无间》时磁盘上零明文 `Flash.ocx`、零残留进程、零临时痕迹，彻底避免杀软与反作弊系统误扫。
4. **彻底告别原版 `4399Start` 的高危特征**
   - 相比原版捆绑 Cheat Engine `speedhack.dll` / `gameSpeed.dll`、易语言 + UPX 加壳、内嵌 `ESPI11.dll`、`mimalloc` 内存分配器 Hook、强制 `requireAdministrator` 提权、硬编码 RC4 密码加密及粗暴全局清缓存，新版彻底移除 Cheat Engine `speedhack.dll`、Inline Hook 与一切跨进程注入，做到 **零加壳、零跨进程注入、零第三方 DLL、普通用户权限（`asInvoker`）、源码完全公开可审计**；内置可选变速仅在用户主动选择非 1.0x 倍速时，对当前进程内私有 `Flash.ocx` 执行可还原的 IAT 时钟缩放（默认 1.0x 不启用，重置或退出时自动还原）。
5. **v3.3.50 全仓安全与稳定性深度加固**
   - **凭据库、配置与核心边界加固（`src/credential_store.cpp`、`src/config.cpp`、`src/cross_il_mutex.h`、`src/browser_host.cpp`）**：加固 DPAPI 凭据库路径/重解析点校验、共享冲突重试、剪贴板自动清除与敏感内存擦除，并为临时凭据文件句柄补齐 `FILE_READ_ATTRIBUTES` 权限以确保 `GetFileInformationByHandle` 校验通过；强化跨 IL 互斥锁、目录合并基线、CLI URL 校验、JSON 节点上限与 `ScopedComPtr::Reset` 引用释放。
   - **Flash 隔离、变速、冷存储与 PE 审计加固（`src/flash_isolator.cpp`、`src/time_scale.cpp`、`guard/`、`tools/verify_clean_pe.py`）**：加固 COM 线程校验、重入关闭、注册表锁回滚与 OCX/锁文件重解析点校验；变速模块在 IAT 解引用前经 `VirtualQuery` 校验 PE 内存区间；冷存储回写校验核心二进制 SHA-256、锚定文件/目录物理路径并加固 PE 证书与 RWX 节区审计。
6. **v3.3.49 第 52 轮 0 严重/0 高危/0 中危审查后 3 项低危全收口**
   - **启动解析回写失败对称回滚（`src/launcher_ui.cpp`，1 项低危）**：`WM_APP_LAUNCH_RESOLVED` 在 `SaveGameCatalog` 失败时对称回滚内存中的 `it->second.src`，消除内存态与磁盘 RMW 基线漂移。
   - **临时目录短路径展开与回退浏览器黑名单统一（`src/game_tools.cpp`，2 项低危）**：`NormalizePathForPrefixCompare` 对未创建子目录向上回溯至最长已存在父目录展开 `GetLongPathNameW`，`IsPathUnderTempDirectory` 允许目录相等判定；抽取 `IsAllowedBrowserExecutablePath` 统一 `QueryAppPathExecutable`、默认浏览器与 `src/game_resolver.cpp` Edge App 启动链的系统解释器黑名单纵深防御。
7. **v3.3.48 第 51 轮 0 严重/0 高危审查后 3 项历史深层边界全收口**
   - **游戏目录无基线合并与冲突重排收口（`src/config.cpp`，1 项中危 + 1 项低危）**：`LoadGameCatalog` 在文件缺失时写入空基线，`SaveGameCatalogLocked` 在无基线时仍执行 RMW 三向合并与 `read_error` 读错保护，消除多实例首次建档并发覆盖；`MergeGameCatalog` 冲突 ID 重排时同步重映射 `disk.last_selected_id`，避免焦点错指。
   - **变速回滚栈化零堆分配收口（`src/time_scale.cpp`，1 项低危）**：`deferred_frees` 改用栈上定长 `noexcept` `DeferredModuleList` 并复用已 pin 模块，彻底消除 OOM 回滚路径堆分配与持锁 `FreeLibrary` 风险。
8. **v3.3.47 第 50 轮 0 严重/0 高危审查后 4 项历史深层边界全收口**
   - **守护清理防 TOCTOU 与设备前缀对称收口（1 项中危 + 1 项低危）**：会话目录递归与根目录删除全程锚定已锁定物理路径 `root_final`/`child_final`，彻底消除祖先联接点 TOCTOU；`NormalizeCanonicalPath` 对称剥离 `\\.\UNC\` 与 `\\.\X:\` 前缀。
   - **Flash 会话锁防滞留、变速 OOM 零分配回滚与外部工具边界收口（2 项低危 + 3 项结构优化）**：`InitPrivateFlash`/`InitSessionIeFeatures` 锁外补采 `.launcher.lock` 后复核活跃计数防卸载滞留；`time_scale.cpp` 为 `g_restoring` 与 `deferred_frees` 补齐 RAII 守卫且 `RestoreLocked` 原地压缩零堆分配；收口 `game_tools.cpp` 注册表读串复用、`USERPROFILE` 动态缓冲与安全工作目录绝对路径校验。

> 逐项安全对比与反作弊兼容分析请查阅同目录下的 [`SECURITY_COMPARISON.md`](./SECURITY_COMPARISON.md)。

---

## 二、目录结构

```text
Clean4399Launcher/
├── SafeLaunchGuard.exe              # 【日常推荐入口】纯净跳板（作业对象清场 + 会话隔离 + 冷存储支持）
├── Clean4399Launcher.exe            # 纯净启动器主程序（无壳、普通权限，由跳板自动拉起）
├── build.bat                        # Windows 一键编译脚本（同时构建 Clean4399Launcher.exe 与 SafeLaunchGuard.exe）
├── Makefile                         # 交叉编译 / 命令行构建配置
├── README.md                        # 本使用手册（v3.3.50）
├── SECURITY_COMPARISON.md           # 新旧版本安全架构对比文档（v3.3.50）
├── guard/                           # SafeLaunchGuard 纯净跳板 C++17 源码
├── src/                             # Clean4399Launcher 主程序 C++17 源码（含 flash_isolator 模块）
├── tools/                           # 自动化 PE 纯净度审计脚本（verify_clean_pe.py）
└── data/                            # 纯静态安全数据与私有 Flash 目录
    ├── data.json                    # 游戏目录配置（兼容原版格式）
    ├── recovery.json                # 默认游戏列表备份（用于“恢复默认”）
    ├── icon/                        # 15 个游戏静态 .ico 图标
    └── flash/                       # 免注册私有 Flash 隔离目录
        └── 把Flash.ocx放这里.txt     # 私有 Flash.ocx 放置指引（将 32 位 Flash.ocx 放于此）
```

---

## 三、日常双文件使用指南（推荐流程）

### 第 1 步：放入私有 `Flash.ocx`（仅首次需要，玩 Flash 页游必看）

1. 准备一份干净的单文件 **32 位（x86）`Flash.ocx`**（文件名可为 `Flash.ocx` 或 `Flash32_*.ocx`，不含 Flash 中心，无需安装程序）。
2. 将其直接复制到 `data\flash\` 目录下（也可先打开启动器，在界面中点击打开私有 Flash 目录）。
3. **不需要**运行任何 Flash 安装包，也**不需要**执行 `regsvr32`。

### 第 2 步：平时直接双击 `SafeLaunchGuard.exe` 启动游戏

1. **直接双击 `SafeLaunchGuard.exe`**（普通用户权限，不会弹出 UAC 管理员提示）。
2. 跳板会自动：
   - 创建本次会话专属的临时目录，并将子进程环境变量 `TEMP`/`TMP` 重定向至该隔离目录；
   - 创建 Windows Job Object（启用 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 与 `JOB_OBJECT_LIMIT_BREAKAWAY_OK`），将 `Clean4399Launcher.exe` 加入作业对象并启动；
   - 启动器自动检测 `data\flash\` 下的私有 `Flash.ocx`，通过免注册 COM 进程内私有加载，即可直接进入《造梦西游》《爆枪突击》《洛克王国》《赛尔号》等游戏，**100% 保留原生云存档机制**。
3. **玩完直接关闭窗口**：
   - 无需手动清理进程或缓存，`SafeLaunchGuard.exe` 在主进程退出后会持续巡检作业内是否仍有可见游戏窗口，待全部可见窗口关闭（或无窗口孤儿进程宽限期满）后通过 Job Object 安全收口并清理作业内的启动器与游戏进程树（绝无后台残留），而用户显式打开的外部浏览器（4399 论坛、搜索、Edge 独立模式）与资源管理器目录已通过 Breakaway 脱出作业，不会被误杀；同时彻底删除会话临时目录，并仅清理 `4399.com` 等 4399 官方关联域名的临时缓存条目，随后安静退出。

> 说明：`Clean4399Launcher.exe` 仍保留独立运行能力，并支持命令行参数（如桌面快捷方式 `Clean4399Launcher.exe --play <游戏ID>`）；但日常游玩**强烈建议统一双击 `SafeLaunchGuard.exe`**，以享受完整的作业对象进程树清场与会话隔离保护。
>
> **安全边界说明**：`SafeLaunchGuard.exe` 的定位是**进程生命周期托管与会话/冷存储清理跳板**，而非系统级强隔离沙箱。当前采用 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）实现进程树彻底清场与冷存储/会话目录回收，运行在当前用户的 **Medium IL** 标准令牌下并保留 `JOB_OBJECT_LIMIT_BREAKAWAY_OK`，以便正常支持通过系统默认浏览器打开外部链接、读写当前用户 `%APPDATA%` 凭据库（DPAPI）与快捷方式图标，以及管理会话级临时 `HKCU` Flash 隔离键（不强行施加 Restricted Token / Low IL 或破坏正常交互的 UI 限制）。

### 第 3 步：游戏窗口内置实用功能

- **游戏管理**：双击列表或点击**启动游戏**进入独立窗口；支持添加/编辑/删除自定义游戏、从 `data/recovery.json` 恢复默认列表、一键创建桌面快捷方式。
- **画面控制**：刷新、重载、缩放比例（75% / 100% / 125% / 150% / 自适应）、窗口置顶、全屏切换（切换期合并单次重排并修复跨屏异构 DPI 全屏退出竞态）、自定义标题与弹窗 owner 浮窗过滤（防止异步解析失败弹窗误挂倍速浮窗或隐藏窗口）；内置 **Stage3D 运行时看门狗**（支持稳态退避并过滤原生 `<object><embed>` 嵌套回退节点以降低挂机轮询开销）自动监测并修正高 DPI 或缩放导致的舞台偏移，同时支持菜单或快捷键 **`Ctrl+Shift+R`** 一键强制修复 Flash 画面错位。
- **辅助工具**：客户区一键截图（24 位 BMP 保存至桌面）、**仅当前进程静音**（不影响系统其他程序）、安全整理工作集内存、精准清理 `4399.com` 等 4399 官方关联域名的临时缓存。
- **账号保险箱**：基于 Windows 系统级 **DPAPI**（绑定当前 Windows 用户密钥）加密存储于 `%APPDATA%\Clean4399Launcher\vault.dat`，告别明文/弱加密风险。

---

## 四、可选冷存储模式（`SafeLaunchGuard.exe --pack`）

如果你平时常玩 **《永劫无间》** 等搭载内核级反作弊（NEAC）的竞技网游，或者希望在未玩 4399 时连硬盘上也不保留散落的启动器本体与 `Flash.ocx`，可以启用 v3.3.50 的 **冷存储模式**：

### 开启步骤

1. 先按上文要求把干净的 32 位 `Flash.ocx` 放入 `data\flash\`，并确认双击 `SafeLaunchGuard.exe` 能正常玩游戏。
2. 在项目根目录打开命令提示符（CMD）或 PowerShell，执行：
   ```cmd
   SafeLaunchGuard.exe --pack
   ```
3. 跳板会使用内置纯 C++ 二进制打包器（不调用 PowerShell 或任何外部工具），将运行所需文件封装为同目录下的单一冷存储文件 **`launcher.pkg`**。
4. 打包完成后，`Clean4399Launcher.exe` 与整个 `data\` 目录（含 `data.json`、图标与 `data\flash\Flash.ocx`）均已封入 `launcher.pkg`，你可以将同级散落的 `Clean4399Launcher.exe` 与 `data\` 目录一并移走或删除，仅保留 `SafeLaunchGuard.exe` 与 `launcher.pkg`（启用冷存储模式后，同级散落的 `data\` 不会被读取，游戏列表与配置修改会在退出时自动回写至 `launcher.pkg`）。

### 运行与防误扫原理

- **玩 4399 时**：双击 `SafeLaunchGuard.exe`，它检测到 `launcher.pkg` 后会自动将其解包至本次会话专属的临时隔离目录，并在 Windows Job Object 沙箱中拉起游戏。
- **快捷方式图标持久化与退出自动回写**：在冷存储模式下创建桌面快捷方式时，游戏图标会自动复制到 `%APPDATA%\Clean4399Launcher\shortcut_icons\` 持久保存；在会话中新增/编辑游戏或修改配置后，只要程序正常退出，跳板会先通过跨进程互斥锁、包基线校验与原子替换将变更自动回写进 `launcher.pkg`，确保改动不会丢失。
- **关游戏后**：待全部可见游戏窗口关闭（含无窗口孤儿进程巡检收口）并完成必要的 `launcher.pkg` 自动回写后，跳板立刻终结作业内的启动器与游戏进程树（不误杀已按需 Breakaway 脱出作业的外部浏览器与资源管理器目录）并**递归删除整个临时解包目录**，同时清理 `4399.com` 等 4399 官方关联域名的临时缓存。
- **打《永劫无间》时**：后台零相关进程、零残留注册表 Flash 项（临时 `HKCU` 键已随退出自动清理）、磁盘零明文 `Flash.ocx` 与多余可执行文件，从根源上避免被杀毒软件启发式引擎或反作弊环境检测误扫。

---

## 五、运行模式对照：私有 Flash 隔离 vs Edge 应用模式

| 运行方式 | 适用游戏 | 核心原理与优势 |
| :--- | :--- | :--- |
| **私有免注册 `Flash.ocx` 隔离模式（默认推荐）** | 《造梦西游》《爆枪突击》《洛克王国》《赛尔号》《生死狙击》等 **经典 4399 Flash 页游** | 将单文件 32 位 `Flash.ocx` 放入 `data\flash\`，通过进程内 `CoRegisterClassObject` + 会话级临时 `HKCU` 键私有加载（零 `HKLM`、无需管理员权限，退出时通过跨进程锁自动清理）；**不装 Flash 中心、不用 Ruffle 模拟器，100% 保护云存档** |
| **Edge / Chrome 应用模式（`--app`）** | 4399 **HTML5 页游**，或无需 ActiveX 的现代网页游戏 | 调用系统自带 Microsoft Edge（优先）或 Google Chrome 以无地址栏 `--app=<URL>` 独立窗口运行，支持现代 Chromium 硬件加速 |

> 若系统本身已安装合法的企业版/原生 32 位 Flash ActiveX 且 `data\flash\` 中未放置私有文件，启动器也可回退使用系统 ActiveX；但为避免系统级污染与后台服务，仍强烈推荐使用 `data\flash\` 私有免注册隔离模式。

---

## 六、如何在 Windows 下自行从源码重新编译

为确保 100% 透明与可审计，你可以在本地审查 `src/` 与 `guard/` 下的全部 C++17 源码，并使用 `build.bat` 自行编译。

> **架构说明**：为原生兼容 32 位 `Flash.ocx` ActiveX 控件，项目默认编译为 **32 位（x86 / Win32）** 原生可执行文件，可在 64 位 Windows 10/11 上通过 WoW64 稳定运行。

### 编译环境要求（任选其一）

1. **MinGW-w64（推荐，轻量免安装大型 IDE）**：
   - 安装 [MSYS2](https://www.msys2.org/) 或独立版 **MinGW-w64（i686 / 32 位）**，并将 `i686-w64-mingw32-g++`（或 `g++`）与 `windres` 加入系统 `PATH`。
   - MSYS2 用户可在 MINGW32 终端执行：
     ```bash
     pacman -S mingw-w64-i686-gcc
     ```
2. **Visual Studio / MSVC Build Tools（x86 工具链）**：
   - 安装 Visual Studio 2019/2022（勾选“使用 C++ 的桌面开发”），打开 **x86 Native Tools Command Prompt for VS**。

### 编译步骤

1. 打开终端并进入项目根目录：
   ```cmd
   cd /d 你的路径\Clean4399Launcher
   ```
2. 运行一键构建脚本：
   ```cmd
   build.bat
   ```
3. 编译脚本采用静态运行库链接（无需额外安装运行库 DLL），并在启用 Python 时自动调用 `tools\verify_clean_pe.py` 对生成的二进制执行 PE 纯净度审计。
4. 编译完成后，请**严禁**使用 UPX 等任何加壳工具压缩生成的 `.exe`，直接放入 `data\` 旁运行即可。
