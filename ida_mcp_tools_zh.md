# ida-mcp 工具清单（中文）

基于 `2026-04-02` 当前 live MCP 服务整理。

- 基础工具：`108`
- `dbg` 扩展工具：`39`
- 唯一工具总数：`147`

说明：

- 下文按用途分类，不按字母排序。
- `dbg` 类工具依赖调试器会话；未启动调试器时通常会返回 `Debugger not running`。
- “兼容旧版别名”是为了兼容老客户端保留的旧名字；新脚本优先使用当前主工具名。

**1. 服务与总览**

- `server_health`：检查 MCP 服务、当前 IDB、自动分析、Hex-Rays、字符串缓存等是否就绪。
- `server_warmup`：预热 IDA 子系统，减少第一次调用时的卡顿或初始化失败。
- `survey_binary`：一键给出样本总览，包括元数据、段、入口点、统计、字符串、导入和高层函数分布。

**2. 基础枚举与定位**

- `entity_query`：统一查询函数、全局、导入、字符串、名字等实体，支持过滤、分页和字段投影。
- `list_funcs`：按简单过滤条件列出函数。
- `func_query`：按名字、大小、类型信息等更细条件查询函数。
- `lookup_funcs`：按地址或函数名直接查函数。
- `list_globals`：列出全局符号。
- `imports`：分页列出导入项。
- `imports_query`：按模块名、导入名等条件查询导入项。

**3. 数据读取与转换**

- `get_bytes`：按地址和长度读取原始字节。
- `get_int`：按指定整数类型读取内存中的整数值。
- `get_string`：读取某地址处的字符串内容。
- `get_global_value`：读取全局变量或符号当前的静态值。
- `int_convert`：把数字在十进制、十六进制、二进制、字节串、ASCII 之间转换。

**4. 函数分析与控制流**

- `decompile`：反编译函数，返回伪代码。
- `disasm`：反汇编函数，返回指令文本。
- `basic_blocks`：获取函数 CFG 的基本块、前驱和后继。
- `callees`：列出某函数调用到的目标函数。
- `callgraph`：从指定根函数构建有界调用图。
- `analyze_function`：对单个函数做紧凑综合分析，包含伪代码、字符串、常量、调用关系和基本块指标。
- `analyze_batch`：对一个或多个函数做可配置的综合分析。
- `analyze_component`：把一组相关函数当成一个逻辑组件来分析。
- `func_profile`：给函数做轮廓统计，例如大小、调用关系、字符串和常量等摘要。
- `find_paths`：在 CFG 中找从源地址到目标地址或目标调用点的路径。
- `identify_main_workflow`：识别程序主要流程入口，并给出高层工作流摘要。
- `summarize_call_chain`：对某个根函数向下的调用链做压缩总结。
- `cluster_functions_by_role`：按入口、调度、初始化、解码、网络等角色对函数聚类。
- `export_funcs`：导出函数信息，可选 JSON、原型或 C 头格式。
- `export_workflow_report`：导出工作流分析报告，便于留档或继续喂给其他模型。

**5. 搜索与交叉引用**

- `find`：统一搜索字符串、立即数、数据引用、代码引用。
- `find_regex`：按正则表达式搜索数据库中的字符串。
- `find_bytes`：按字节模式搜索，支持 `??` 通配。
- `insn_query`：按助记符、操作数、作用范围等条件查询指令。
- `xrefs_to`：列出指向某地址的交叉引用。
- `xref_query`：按方向、类型、分页等条件查询交叉引用。
- `xrefs_to_field`：找结构体字段的引用位置。
- `trace_data_flow`：沿 xref 做多跳数据流跟踪。
- `suggest_indirect_call_targets`：为间接调用或跳转推测可能目标。

**6. 类型、结构与栈**

- `declare_type`：向本地类型库声明 C 类型定义。
- `enum_upsert`：创建或增量更新枚举，不做破坏性重建。
- `type_query`：查询本地类型库，支持过滤、分页和成员展开。
- `type_inspect`：查看某个命名类型的声明、大小、成员等详情。
- `type_apply_batch`：批量应用类型修改，并返回整体状态。
- `set_type`：给函数、全局、局部、栈成员设置类型。
- `infer_types`：推断目标地址可能的类型并返回推断结果。
- `read_struct`：按结构体类型读取某地址处的成员值。
- `search_structs`：按名字模式搜索结构体或联合体。
- `infer_struct_from_accesses`：从指针加偏移访问模式反推结构体布局。
- `recover_class_layout`：从 vtable 类数据推测类布局和方法表。
- `suggest_function_prototype`：根据上下文为函数猜测更合理的原型。
- `rename_fields_by_usage`：按使用方式给结构体字段建议名称，必要时可回写。
- `stack_frame`：查看某函数的栈帧和栈变量。
- `declare_stack`：创建栈变量声明。
- `delete_stack`：删除栈变量。

**7. 修改、注释与补丁**

- `rename`：批量重命名函数、全局、局部变量、栈变量。
- `append_comments`：向地址追加注释，并默认去重重复内容。
- `set_comments`：设置地址注释，同时覆盖反汇编和反编译视图。
- `annotate_strings_back_to_xrefs`：把已确认的明文字符串或配置值回写到引用点注释里。
- `diff_before_after`：在改名、改类型、加注释后立刻对比修改前后的反编译效果。
- `patch`：直接按字节补丁修改程序。
- `patch_asm`：按汇编语句补丁修改指令。
- `put_int`：按整数类型把数值写回指定地址。
- `define_code`：把某段字节定义为代码指令。
- `define_func`：定义函数，必要时让 IDA 自动推边界。
- `undefine`：把现有定义取消回原始字节状态。
- `mark_dead_blocks`：标记不可达基本块，可选回写注释。
- `idb_save`：保存当前 IDB，可另存到指定路径。

**8. 调试与动态观察**

- `break_on_all_callers`：在某函数的所有直接调用者处下断点，便于批量采样调用现场。
- `collect_args_on_breakpoint`：在断下时采集寄存器和栈上的参数候选值。
- `collect_decrypted_strings`：在调试暂停时，尝试从寄存器或内存里收集可能的解密后字符串。
- `dbg_add_bp`：添加断点。
- `dbg_bps`：列出当前断点。
- `dbg_continue`：继续运行调试器。
- `dbg_delete_bp`：删除断点。
- `dbg_exit`：退出调试器会话。
- `dbg_gpregs`：获取当前线程通用寄存器。
- `dbg_gpregs_remote`：获取指定线程的通用寄存器。
- `dbg_read`：读取调试器目标进程内存。
- `dbg_regs`：获取当前线程完整寄存器集。
- `dbg_regs_all`：获取全部线程的完整寄存器集。
- `dbg_regs_named`：获取当前线程指定名字的寄存器。
- `dbg_regs_named_remote`：获取指定线程指定名字的寄存器。
- `dbg_regs_remote`：获取指定线程的完整寄存器集。
- `dbg_run_to`：运行到某个地址。
- `dbg_stacktrace`：获取当前调用栈。
- `dbg_start`：启动调试器会话。
- `dbg_step_into`：单步步入。
- `dbg_step_over`：单步步过。
- `dbg_toggle_bp`：启用或禁用断点。
- `dbg_write`：向目标进程内存写数据。
- `run_to_address`：更高层的“跑到某地址”封装。
- `run_until_function`：运行到某个函数入口。
- `snapshot_registers_and_stack`：抓取寄存器和一段栈快照。
- `trace_return_values`：在目标函数返回后采样返回值。
- `watch_memory_range`：观察某段内存，支持快照对比和尽力安装监视。

**9. 混淆、恶意样本与审计**

- `batch_tag_all_functions`：批量给函数打标签，例如角色、恶意行为、混淆、审计提示。
- `classify_malware_behaviors`：按网络、持久化、注入、加密、反分析等行为给样本做归类。
- `detect_obfuscation_patterns`：检测常见混淆模式，并附证据和后续建议。
- `diff_analysis_between_snapshots`：比较两份项目快照，找出分析结果变化。
- `export_project_summary`：导出项目级摘要，适合留档或交接。
- `extract_config_artifacts`：提取 URL、IP、注册表、路径、互斥体等配置痕迹。
- `extract_iocs`：提取 IOC 风格指标。
- `find_anti_vm_checks`：找反虚拟机、反沙箱、反调试检查。
- `find_memory_corruption_candidates`：找可能的内存破坏点或危险 API 使用点。
- `find_persistence_mechanisms`：找持久化相关逻辑，例如自启动、服务、启动目录。
- `find_process_injection_paths`：找进程注入、远程内存操作相关路径。
- `find_string_decoder_candidates`：找可能的字符串解码器或轻量配置转换函数。
- `find_taint_sources_and_sinks`：找用户可控输入到危险汇点的潜在线路。
- `generate_fuzz_entrypoints`：为模糊测试生成候选入口和初步 harness 思路。
- `prioritize_functions_for_manual_review`：给函数排序，指出优先人工审阅的目标。
- `recover_flattened_dispatcher`：恢复疑似控制流平坦化调度器的证据和状态块。
- `trace_decoder_callsites`：跟踪解码函数的调用点和周边上下文。
- `trace_user_controlled_length`：梳理用户可控长度参数流向敏感操作的线索。

**10. Python 脚本能力**

- `py_eval`：在 IDA 进程上下文里直接执行 Python 代码，并返回结果、标准输出和错误输出。

**11. 兼容旧版调用名**

- `analyze_funcs`：旧版别名；用于综合分析一个或多个函数，供老客户端继续调用。
- `analyze_strings`：旧版别名；用于按过滤条件分析字符串列表。
- `apply_types`：旧版别名；兼容老的批量类型应用调用方式。
- `callers`：旧版别名；查询某函数的调用者列表。
- `cursor_addr`：旧版别名；只返回当前光标地址。
- `cursor_func`：旧版别名；只返回当前光标所在函数。
- `dbg_callstack`：旧版别名；等价于当前调用栈查询。
- `dbg_current_gpregs`：旧版别名；查询当前线程通用寄存器。
- `dbg_current_regs`：旧版别名；查询当前线程指定寄存器。
- `dbg_enable_bp`：旧版别名；启用或禁用断点。
- `dbg_gpregs_thread`：旧版别名；查询指定线程通用寄存器。
- `dbg_list_bps`：旧版别名；列出断点。
- `dbg_read_mem`：旧版别名；读取目标进程内存。
- `dbg_regs_cur`：旧版别名；查询当前线程完整寄存器。
- `dbg_regs_for_thread`：旧版别名；查询指定线程的指定寄存器。
- `dbg_regs_thread`：旧版别名；查询指定线程完整寄存器。
- `dbg_write_mem`：旧版别名；写目标进程内存。
- `entrypoints`：旧版别名；列出入口点。
- `find_insn_operands`：旧版别名；按操作数条件找指令。
- `find_insns`：旧版别名；按助记符序列找指令。
- `get_u8`：旧版别名；读取 8 位无符号整数。
- `get_u16`：旧版别名；读取 16 位无符号整数。
- `get_u32`：旧版别名；读取 32 位无符号整数。
- `get_u64`：旧版别名；读取 64 位无符号整数。
- `idb_meta`：旧版别名；读取 IDB 元数据。
- `local_types`：旧版别名；列出本地类型。
- `search`：旧版别名；统一搜索入口。
- `segments`：旧版别名；列出段信息。
- `strings`：旧版别名；列出字符串。
- `struct_info`：旧版别名；查看结构体详情。
- `structs`：旧版别名；列出结构体。
- `xref_matrix`：旧版别名；构建实体之间的引用矩阵。
