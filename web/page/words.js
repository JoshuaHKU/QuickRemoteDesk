// Every word of the page, in both languages, and the choice between them.
export const WORDS = {
  zh: {
    other_lang: 'English',
    login: '登录', logout: '退出登录', username: '账号', password: '密码', first_time: '首次使用或重新绑定验证器', back_to_login: '返回登录',
    code: '验证码（6 位数字）', recovery_code: '恢复码', use_recovery: '用恢复码登录', use_code: '用验证码登录', temp_code: '临时登录码', use_temp: '用管理员给的临时登录码',
    code_scope: '这个验证码用于网页入口和管理台登录，不保护 QRDesk 程序里的账号登录。',
    bind_title: '绑定验证器', bind_help: '需要管理员发给你的绑定码（24 小时内有效）。收到的是绑定链接时，直接打开它就能绑定；打不开的，把链接里 # 后面的部分填到“绑定码”。', bind_code: '绑定码', next: '继续',
    scan: '用验证器应用扫描，或手工输入下面的密钥，再填入它显示的验证码：',
    recovery_help: '绑定完成。请把这些恢复码存到安全的地方：手机丢了时用它登录，每个只能用一次。离开本页后不会再显示。',
    own: '两步验证', own_title: '更换手机或恢复码', own_help: '要你的密码，再加手机上现在的 6 位数字或一个恢复码。QRDesk 程序的登录不受影响。', own_phone: '换新手机：新手机绑好之前，旧手机继续有效；绑好后要重新登录', own_codes: '换一批恢复码：旧的立即作废',
    own_use_recovery: '改用恢复码', own_use_code: '改用验证码', own_back: '返回我的设备', own_keep: '用新手机的验证器扫码。确认之前，旧手机继续有效。', own_codes_done: '旧的恢复码已作废。请把下面这些存到安全的地方：手机不在身边时用它登录，每个只能用一次。离开本页后不会再显示。',
    my_devices: '我的设备', refresh: '刷新', connect: '连接', online: '在线', offline: '离线', no_devices: '这个账号下还没有设备。',
    dev_off: '未允许浏览器控制，请在那台电脑上打开', dev_old: '不支持浏览器控制，请升级那台电脑上的 QRDesk', dev_unknown: '在线，正在确认能否用浏览器控制…',
    offline_how: '这台电脑离线。请确认它已开机、已联网，并且 QRDesk 正在运行。',
    dev_off_how: '那台电脑没有允许从浏览器控制。请在那台电脑的 设置 › 本机被控 › 来自浏览器 里打开“允许从浏览器控制本机”。',
    dev_old_how: '那台电脑上的 QRDesk 版本太旧。请先在那台电脑上升级 QRDesk。',
    public_computer: '在别人的电脑上，用完请退出登录。',
    display: '显示器', quality: '画质', q_low: '流畅', q_balanced: '均衡', q_best: '清晰', special_keys: '特殊键…',
    switch_window: '切换窗口', lock_screen: '锁定屏幕', swap: '⌘ 与 Ctrl 互换', swap_help: '一端是 Mac 时，让复制、粘贴等快捷键按习惯使用',
    copy: '复制', copy_help: '把远端剪贴板里的文字放进这台电脑的剪贴板', copied: '已复制', try_again: '重试', reload: '刷新页面',
    clip: '同步剪贴板', clip_help: '两台电脑复制的文字互相可用。关闭后，粘贴的是对方电脑自己剪贴板里的内容', clip_in: '对方电脑复制的文字已放进这台电脑的剪贴板',
    files: '传文件', menu: '操作与设置', close: '关闭', cancel: '取消', help: '操作说明',
    t_keyboard: '键盘', t_mode: '手指操作', t_mode_pad: '触控板式', t_mode_direct: '直接点按', t_mode_off: '不用触控方式',
    t_mode_pad_help: '手指推动指针，点一下在指针处单击', t_mode_direct_help: '手指点哪里就点哪里；长按是右键', t_mode_off_help: '由浏览器把触摸当作鼠标',
    t_hold: '按住拖动', t_right: '右键', t_fit: '适合屏幕', t_hide_keys: '收起', k_back: '退格', k_paste: '粘贴', k_up: '上', k_down: '下', k_left: '左', k_right: '右',
    t_help_words: '正在输入的词，会在点画面或按快捷键之前先发出去。拼音等还没选好的词：点画面会丢掉，按快捷键会提示先选好。打字时把手机竖过来更方便：横着时键盘上方只剩一两行画面',
    t_help: '滑动移动指针，点一下单击，双指点右键，双指滑动滚动，长按再滑动拖拽，捏合放大',
    fps: '帧率', fps_note: '有其他人同时观看时，以最低的为准', fps30_help: '够用，更省电', fps60_help: '拖动更顺，更耗电',
    slow_net: '网络慢时', slow_scale: '降低分辨率', slow_keep: '保持分辨率', scale_help: '保持流畅，暂时变糊', keep_help: '文字清楚，可能变慢',
    q_low_help: '文字可能发虚，最省流量。约 1 Mbps，每小时约 0.5 GB', q_balanced_help: '日常使用。约 1.4 Mbps，每小时约 0.6 GB', q_best_help: '小字最清楚。约 3 Mbps，每小时约 1.4 GB',
    q_note: '按 1080p、画面不停变化估算；4K 约为 2.4 倍，静止时少得多',
    watch_only: '仅观看', watch_only_tap: '仅观看，点一下恢复操作', watch_only_help: '不发送鼠标和键盘，也不同步剪贴板。重新进入后恢复', control_back: '已恢复操作', input_denied: '对方不允许操作',
    leave_lock: '断开并锁屏', leave_lock_help: '正在使用那台电脑的人也会被锁在外面', lock_wait: '正在锁屏…', lock_done: '已锁屏并断开', lock_failed: '那台电脑没有锁上', lock_unsure: '没能确认那台电脑已锁屏',
    lock_denied: '那台电脑没有锁屏：对方不允许操作', lock_sent: '已发出锁屏命令，这个版本无法确认是否锁上', lock_retry: '重试', leave_anyway: '直接断开',
    details: '连接详情', copy_details: '复制详情', d_rtt: '延迟', d_picture: '画面', d_rate: '帧率和流量', d_queue: '等待解码', d_restarts: '重新开始解码', d_peer: '对方', d_path: '路径', d_path_is: '经服务器中继，端到端加密', d_time: '已连接',
    paste_text: '粘贴文字', paste_hint: '在这里粘贴或输入文字', paste_remote: '粘贴到远端', type_remote: '逐字输入', type_enter_warn: '这段文字有换行，会按 {n} 次回车。继续吗？', type_go: '继续', type_too_long: '逐字输入最多 2,000 字',
    type_progress: '正在逐字输入 {n} / {m}', type_stopped: '逐字输入已停止，已输入 {n} / {m} 字', paste_no_clip: '“粘贴到远端”不可用：没有打开“同步剪贴板”，或对方不允许使用剪贴板',
    to_toolbar: '按 {k} 跳到工具栏',
    awake: '保持亮屏', awake_help: '连接期间屏幕不自动变暗。10 分钟没有触摸就恢复', awake_no: '这个浏览器不支持', add_home: '想全屏使用，请在浏览器菜单里选“添加到主屏幕”，再从主屏幕打开（要单独登录一次）',
    f_send: '发到电脑', f_get: '从电脑取回', this_phone: '这台手机', this_tablet: '这台平板', this_computer: '这台电脑',
    f_to: '从{p} → {d}', f_to_where: '放到：对方登录用户的主文件夹 › QRDesk-Web › Received', f_from: '从 {d} 的主文件夹 › QRDesk-Web › To browser → {p}', f_from_where: '保存位置由浏览器决定',
    f_choose: '选择照片或文件', f_start: '开始发送（{n} 个，共 {size}）', f_fetch: '取回', f_empty: '把文件放进那台电脑的“QRDesk-Web/To browser”文件夹，再点刷新', f_skipped: '有 {n} 个没有列出（文件夹、链接、隐藏文件，或名字不能用的）',
    f_folder: '在电脑上打开这个文件夹', f_folder_asked: '已请那台电脑打开文件夹，关闭这个窗口就能在画面里看到',
    f_wait: '等待中', f_sending: '正在发送', f_getting: '正在取回', f_saved: '已存到 {d} 的 Received：{name}', f_got: '已取回，还没有保存', f_gone: '已保存，不再保留', f_save: '保存到这台设备', f_retry: '重试', f_retry_all: '全部重试', f_remove: '移除',
    f_stay: '传送时请不要锁屏或切换应用', f_leave: '还有文件没有传完，或取回后还没有保存。继续的话，这些文件就没有了。', f_leave_go: '仍然继续',
    f_off: '那台电脑没有允许从浏览器传文件', f_list_off: '那台电脑现在不能取回文件', f_locked: '那台电脑锁着屏幕，或无法确认是否锁屏，请先解锁', f_paused: '那台电脑正在显示管理员确认窗口，已暂停。处理后请重试', f_view_only: '没有操作权限时不能传文件',
    f_too_many: '这一小时传的文件太多，请稍后再试', f_no_user: '那台电脑没有人登录', f_too_big: '文件太大', f_no_space: '那台电脑空间不够', f_quota: '今天的传送量已用完', f_bad_name: '文件名不能用', f_changed: '文件已变化，请刷新或重新选择',
    f_missed: '有文件没有传完，请打开“传文件”查看',
    f_unsure: '可能已经存好，请先到那台电脑的文件夹里看一下，再决定是否重发',
    f_stopped: '那台电脑停止了共享，文件没有传完', f_web_off: '那台电脑关闭了浏览器控制，文件没有传完', f_host_closed: '那台电脑断开了连接，文件没有传完', f_console: '管理台断开了连接，文件没有传完',
    f_lost: '连接断开，文件没有传完', f_busy: '另一处正在传文件，或请求太多，请稍后再试', f_cancelled: '已取消', f_failed: '没有传成', f_full: '取回的文件太多，请先保存或移除一些', f_files_off: '服务器没有开启传文件', f_files_refused: '那台电脑没有接受传文件的连接。请确认它没有锁屏，再重试', f_no_session: '画面连接已断开，文件没有传完',
    they_say: '对方电脑说：',
    fullscreen: '全屏', disconnect: '断开', back: '返回设备列表', again: '重新连接', ok: '确定',
    s_asking: '正在向服务器申请…', s_waiting: '正在等对方电脑应答…', s_relay: '正在接通…', s_open: '正在建立加密连接…', s_retry: '连接断开，{n} 秒后重试…',
    ask_password: '请输入“{d}”这台电脑的密码（不是登录账号的密码）', ask_password_again: '密码不对，请重新输入“{d}”这台电脑的密码（不是登录账号的密码）',
    ask_two_factor: '请输入“{d}”这台电脑的两步验证码（不是登录账号的验证码）', ask_two_factor_again: '验证码不对，请重新输入“{d}”这台电脑的两步验证码（不是登录账号的验证码）',
    ask_accept: '请在那台电脑上点“接受”',
    n_choose_first: '请先选好词，再按这个键', n_word_dropped: '还没选好的词没有发送',
    n_clipboard_too_big: '文字太长，没有粘贴（压缩后最多约 256 KB）', n_no_display: '对方电脑没有可显示的屏幕',
    n_clipboard_not_allowed: '对方不允许使用剪贴板，粘贴的是那台电脑自己剪贴板里的内容',
    b_uac: '对方电脑正在显示管理员确认窗口（UAC），这里无法操作。请在那台电脑上处理；在那台电脑上安装 QRDesk 后，就可以从这里操作',
    b_elevated: '对方电脑最前面的窗口以管理员身份运行，这里的鼠标和键盘对它不起作用。请在那台电脑上处理；在那台电脑上安装 QRDesk 后，就可以从这里操作',
    w_slow: '{n} 秒没有收到数据，网络可能较慢。', w_stalled: '{n} 秒没有收到数据，操作已暂停。', w_now: '立即重连',
    w_picture: '正在等画面…', w_picture_long: '仍在等对方发送画面。', w_decoder: '画面解码卡住，正在恢复…',
    // Why it ended, or did not begin.
    c_offline: '设备不在线', c_not_ready: '服务器还没有收到那台电脑的状态', c_refused: '对方拒绝了连接。请在那台电脑上确认已允许浏览器控制', c_not_allowed: '服务器不允许这次连接', c_old_version: '那台电脑上的 QRDesk 版本太旧，不支持浏览器控制，请先升级',
    c_busy: '服务器上的浏览器连接已满，请稍后重试', c_timeout: '对方没有应答', c_no_link: '没有接通那台电脑：它的网络不通，或服务器不允许这次连接', c_relay_not_listed: '没有可用的中继服务器，请联系管理员',
    c_expired: '登录已过期，请重新登录', c_ended: '连接已结束：这次连接的许可已失效，或这台设备已不在你的账号里', c_network: '网络连接断开', c_switching: '对方电脑正在切换用户，或 QRDesk 正在重新启动', c_host_closed: '对方断开了连接', c_stopped: '对方在本机停止了共享。需要时可以重新连接', c_login_failed: '对方不允许登录',
    c_web_refused: '对方没有接受这次浏览器登录。请重新连接；如果总是这样，请检查那台电脑的时间是否准确', c_web_off: '那台电脑没有允许浏览器控制。请在那台电脑的 设置 › 本机被控 › 来自浏览器 里打开“允许从浏览器控制本机”',
    c_web_id_list: '那台电脑只接受名单里的设备 ID，而浏览器没有 ID，所以不能从浏览器连接', c_web_kind: '从浏览器只能控制屏幕，不能使用其他功能',
    c_bad_identity: '无法确认对方电脑的身份，已停止连接。请联系管理员', c_tampered: '收到的数据不完整或被改动，已断开连接', c_protocol: '对方发来无法识别的数据，已断开连接',
    c_no_decoder: '这个浏览器不能播放对方的画面，请换用最新版的 Chrome、Edge 或 Safari', c_broken: '页面出错，请刷新后重试',
    // Answers of the server.
    e_wrong_credentials: '账号或密码不对', e_locked: '错误次数过多，请稍后再试', e_rate_limited: '操作太频繁，请稍后再试', e_not_allowed: '服务器不允许这次连接', e_empty: '请填写账号和密码',
    e_wrong_code: '验证码不对，或已经用过。换过验证器的，请用新绑定的那个', e_wrong_recovery: '恢复码不对', e_wrong_bind_code: '绑定码不对，或已过期、用过、被撤销、被重新签发。请用管理员最后发给你的那个', e_recovery_only: '验证码错误次数过多，24 小时内只能用恢复码登录', e_totp_start_over: '错误次数过多，请从头绑定。绑定码仍然有效，验证器里请删掉刚才添加的一项',
    e_totp_not_enabled: '这个账号现在没有绑定验证器：还没有绑定过，或已被管理员关闭。请向管理员要绑定码，绑定后再登录', e_totp_already_enabled: '这个账号已经绑定了验证器，直接登录即可。要换手机请联系管理员', e_totp_not_started: '绑定已过期，请重新开始',
    e_totp_rebind: '这个账号的旧手机已报失，旧的验证码和恢复码都已作废。请用管理员发的绑定码或绑定链接重新绑定验证器，再登录',
    e_totp_must_bind: '这个账号要先开启两步验证才能登录。请管理员为它开启，或向管理员要绑定码，绑定后再登录',
    e_totp_bind_here: '这个账号的验证器绑定在另一台服务器上，在这台服务器上要重新绑定。请向管理员要绑定码，绑定后再登录',
    e_totp_unreadable: '服务器读不出这个账号的两步验证密钥。请用恢复码登录，并告诉管理员',
    e_bind_maybe: '两步验证可能已经开启，只是应答没有送到。不要删验证器里的条目，先返回登录，用它的 6 位数字登录试试。能登录就是已开启；没拿到的恢复码，可以请管理员重新生成一批。不能登录，再从头绑定一次。',
    e_own_maybe: '新手机可能已经生效，只是应答没有送到。不要删验证器里的条目，返回后重新登录，先用新手机的 6 位数字试试，不行再用旧手机的。能用新手机登录，就再换一批恢复码。', e_own_again: '错误次数过多，请从头再换一次。旧手机仍然有效，新手机的验证器里请删掉刚才添加的一项', e_own_codes_maybe: '没有收到应答：旧的恢复码可能已经作废，新的一批没有显示出来。请等下一个 6 位数字，再换一次',
    e_use_console: '管理员请在管理台右上角的“我的安全”里更换', e_totp_code_required: '请输入手机上的 6 位数字或一个恢复码', e_target_changed: '账号刚刚有变化，请重新登录后再试',
    e_not_signed_in: '登录已过期，请重新登录', e_not_found: '找不到这台设备', e_backup_server: '这是备用服务器，不提供浏览器控制', e_unavailable: '服务器没有打开浏览器连接',
    e_origin: '地址不符，请用管理员给你的网址打开', e_csrf: '登录状态有变化，请刷新页面', e_network: '连不上服务器', e_other: '服务器出错，请稍后再试',
  },
  en: {
    other_lang: '中文',
    login: 'Sign in', logout: 'Sign out', username: 'Account', password: 'Password', first_time: 'Set up an authenticator, for the first time or again', back_to_login: 'Back to sign-in',
    code: 'Verification code (6 digits)', recovery_code: 'Recovery code', use_recovery: 'Use a recovery code', use_code: 'Use a verification code', temp_code: 'Sign-in code', use_temp: 'Use a sign-in code from an administrator',
    code_scope: 'This code is for signing in to this page and to the admin console. It does not protect the account sign-in inside the QRDesk app.',
    bind_title: 'Set up an authenticator', bind_help: 'You need the setup code your administrator gave you (valid for 24 hours). If you got a setup link, just open it; if it does not open, enter the part after the # as the setup code.', bind_code: 'Setup code', next: 'Continue',
    scan: 'Scan this with your authenticator app, or type in the key below, then enter the code it shows:',
    recovery_help: 'All set. Keep these recovery codes somewhere safe: they let you in if you lose your phone, each one once. They are not shown again.',
    own: 'Two-step verification', own_title: 'New phone or recovery codes', own_help: 'This takes your password and the 6 digits your phone shows now, or a recovery code. Signing in inside the QRDesk app is not affected.', own_phone: 'New phone: the old one works until the new one is set up; then sign in again', own_codes: 'New recovery codes: the old ones stop working at once',
    own_use_recovery: 'Use a recovery code instead', own_use_code: 'Use a verification code instead', own_back: 'Back to my devices', own_keep: 'Scan this with the authenticator on the new phone. Until you confirm, the old phone keeps working.', own_codes_done: 'The old recovery codes no longer work. Keep these somewhere safe: they let you in without the phone, each one once. They are not shown again.',
    my_devices: 'My devices', refresh: 'Refresh', connect: 'Connect', online: 'Online', offline: 'Offline', no_devices: 'This account has no devices yet.',
    dev_off: 'Browser control is off. Turn it on at that computer', dev_old: 'Does not support browser control. Update QRDesk on that computer', dev_unknown: 'Online, checking whether a browser can control it…',
    offline_how: 'This computer is offline. Make sure that it is switched on, connected to the network and running QRDesk.',
    dev_off_how: 'That computer does not allow control from a browser. There, open Settings › Incoming access › From a browser and turn on “Allow control of this device from a browser”.',
    dev_old_how: 'QRDesk on that computer is too old. Update QRDesk there first.',
    public_computer: 'On a computer that is not yours, sign out when you are done.',
    display: 'Display', quality: 'Picture quality', q_low: 'Smooth', q_balanced: 'Balanced', q_best: 'Sharp', special_keys: 'Special keys…',
    switch_window: 'Switch window', lock_screen: 'Lock the screen', swap: 'Swap ⌘ and Ctrl', swap_help: 'With a Mac at one end, keeps copy, paste and the like where you expect them',
    copy: 'Copy', copy_help: 'Put the text of the remote clipboard on this computer’s clipboard', copied: 'Copied', try_again: 'Try again', reload: 'Reload the page',
    clip: 'Share clipboard', clip_help: 'Text copied on one computer can be pasted on the other. When off, pasting uses what the other computer has in its own clipboard', clip_in: 'Text copied on the other computer is now in the clipboard of this one',
    files: 'Files', menu: 'Controls and settings', close: 'Close', cancel: 'Cancel', help: 'How to use it',
    t_keyboard: 'Keyboard', t_mode: 'What fingers do', t_mode_pad: 'Trackpad', t_mode_direct: 'Direct touch', t_mode_off: 'No touch controls',
    t_mode_pad_help: 'The finger pushes the pointer; a tap clicks where the pointer is', t_mode_direct_help: 'A tap clicks where the finger is; holding is a right-click', t_mode_off_help: 'The browser turns touches into a mouse',
    t_hold: 'Hold to drag', t_right: 'Right-click', t_fit: 'Fit to screen', t_hide_keys: 'Hide', k_back: 'Backspace', k_paste: 'Paste', k_up: 'Up', k_down: 'Down', k_left: 'Left', k_right: 'Right',
    t_help_words: 'A word being typed is sent before a tap on the picture or a key of the row. One an input method has not turned into a word yet is dropped by a tap, and has to be chosen before a key. Typing is easier with the phone upright: lying down, only a line or two of the picture is left above the keyboard',
    t_help: 'Slide to move the pointer, tap to click, tap with two fingers to right-click, slide two fingers to scroll, hold then slide to drag, pinch to zoom',
    fps: 'Frame rate', fps_note: 'With several viewers, the lowest one applies', fps30_help: 'Enough for most work, saves battery', fps60_help: 'Smoother dragging, uses more battery',
    slow_net: 'On a slow connection', slow_scale: 'Lower the resolution', slow_keep: 'Keep the resolution', scale_help: 'Stays smooth, blurry for a while', keep_help: 'Text stays clear, may slow down',
    q_low_help: 'Text may look soft; uses the least data. About 1 Mbps, 0.5 GB an hour', q_balanced_help: 'For everyday use. About 1.4 Mbps, 0.6 GB an hour', q_best_help: 'Small text is clearest. About 3 Mbps, 1.4 GB an hour',
    q_note: 'Estimated for 1080p with constant motion; about 2.4 times that at 4K, far less when still',
    watch_only: 'Watch only', watch_only_tap: 'Watch only. Tap to take control', watch_only_help: 'Sends no mouse or keyboard and shares no clipboard. Off again next time', control_back: 'You have control again', input_denied: 'The other computer allows no input',
    leave_lock: 'Disconnect and lock', leave_lock_help: 'Anyone using that computer is locked out too', lock_wait: 'Locking…', lock_done: 'Locked and disconnected', lock_failed: 'That computer did not lock', lock_unsure: 'Could not confirm that the computer is locked',
    lock_denied: 'That computer was not locked: it allows no input', lock_sent: 'The lock command was sent. This version cannot confirm that it worked', lock_retry: 'Try again', leave_anyway: 'Disconnect anyway',
    details: 'Connection details', copy_details: 'Copy details', d_rtt: 'Delay', d_picture: 'Picture', d_rate: 'Frames and data', d_queue: 'Waiting to be decoded', d_restarts: 'Decoder restarts', d_peer: 'Other computer', d_path: 'Path', d_path_is: 'Relayed by the server, encrypted end to end', d_time: 'Connected for',
    paste_text: 'Paste text', paste_hint: 'Paste or type the text here', paste_remote: 'Paste there', type_remote: 'Type it there', type_enter_warn: 'This text has line breaks: Enter will be pressed {n} times. Go on?', type_go: 'Go on', type_too_long: 'Typing is limited to 2,000 characters',
    type_progress: 'Typing {n} / {m}', type_stopped: 'Typing was stopped after {n} of {m} characters', paste_no_clip: '“Paste there” is not available: “Share clipboard” is off, or the other computer does not allow it',
    to_toolbar: 'Press {k} for the toolbar',
    awake: 'Keep the screen on', awake_help: 'The screen does not dim during a session, until nothing was touched for 10 minutes', awake_no: 'This browser does not support it', add_home: 'To use the whole screen, choose “Add to Home Screen” in the browser’s menu and open it from there (you sign in once more)',
    f_send: 'Send to the computer', f_get: 'Get from the computer', this_phone: 'this phone', this_tablet: 'this tablet', this_computer: 'this computer',
    f_to: 'From {p} to {d}', f_to_where: 'Saved in: the signed-in user’s home folder › QRDesk-Web › Received', f_from: 'From {d}, home folder › QRDesk-Web › To browser, to {p}', f_from_where: 'Your browser decides where it is saved',
    f_choose: 'Choose photos or files', f_start: 'Send ({n} files, {size})', f_fetch: 'Get', f_empty: 'Put files into the folder “QRDesk-Web/To browser” on that computer, then refresh', f_skipped: '{n} not listed (folders, links, hidden files, or names that cannot be used)',
    f_folder: 'Open this folder on the computer', f_folder_asked: 'That computer was asked to open the folder. Close this window to see it in the picture',
    f_wait: 'Waiting', f_sending: 'Sending', f_getting: 'Getting', f_saved: 'Saved on {d} in Received: {name}', f_got: 'Here, but not saved yet', f_gone: 'Saved, and no longer kept here', f_save: 'Save to this device', f_retry: 'Try again', f_retry_all: 'Try all again', f_remove: 'Remove',
    f_stay: 'Keep this page open and the screen on while files are moving', f_leave: 'Some files are still moving, or were fetched but not saved. They are lost if you go on.', f_leave_go: 'Go on anyway',
    f_off: 'File transfer from a browser is off on that computer', f_list_off: 'Files cannot be fetched from that computer now', f_locked: 'That computer is locked, or its lock state is unknown. Unlock it first', f_paused: 'Paused while that computer shows an administrator prompt. Try again once it is answered', f_view_only: 'Files need permission to control that computer',
    f_too_many: 'Too many files this hour. Try again later', f_no_user: 'Nobody is signed in on that computer', f_too_big: 'The file is too large', f_no_space: 'Not enough space there', f_quota: 'Today’s transfer limit is used up', f_bad_name: 'That file name cannot be used', f_changed: 'The file has changed. Refresh the list or choose it again',
    f_missed: 'Some files did not get through. Open “Files” to see them',
    f_unsure: 'It may be there already. Look into the folder on that computer before you send it again',
    f_stopped: 'Sharing was stopped at that computer, the file is incomplete', f_web_off: 'Browser control was turned off on that computer, the file is incomplete', f_host_closed: 'That computer ended the connection, the file is incomplete', f_console: 'The connection was ended from the console, the file is incomplete',
    f_lost: 'Connection lost, the file is incomplete', f_busy: 'Files are moving elsewhere, or there were too many requests. Try again later', f_cancelled: 'Cancelled', f_failed: 'The file did not get through', f_full: 'Too many fetched files are kept here. Save or remove some first', f_files_off: 'File transfer is off on the server', f_files_refused: 'That computer did not take the connection for files. Make sure that it is not locked, then try again', f_no_session: 'The remote session has ended, the file is incomplete',
    they_say: 'The other computer says: ',
    fullscreen: 'Full screen', disconnect: 'Disconnect', back: 'Back to the devices', again: 'Connect again', ok: 'OK',
    s_asking: 'Asking the server…', s_waiting: 'Waiting for the other computer…', s_relay: 'Connecting…', s_open: 'Setting up encryption…', s_retry: 'Connection lost. Trying again in {n} s…',
    ask_password: 'Enter the password of the computer “{d}” (not of your account)', ask_password_again: 'Wrong password. Enter the password of the computer “{d}” (not of your account)',
    ask_two_factor: 'Enter the two-step code of the computer “{d}” (not of your account)', ask_two_factor_again: 'Wrong code. Enter the two-step code of the computer “{d}” (not of your account)',
    ask_accept: 'Please click “Accept” on that computer',
    n_choose_first: 'Choose the word first, then press the key', n_word_dropped: 'The word that was not chosen was not sent',
    n_clipboard_too_big: 'The text is too long and was not pasted (about 256 KB after compression)', n_no_display: 'The other computer has no display to show',
    n_clipboard_not_allowed: 'The other computer does not share its clipboard. What it had there itself was pasted',
    b_uac: 'The other computer is showing an administrator prompt (UAC), which cannot be used from here. Deal with it at that computer; with QRDesk installed there, it can be used from here',
    b_elevated: 'The window in front on the other computer runs as administrator and takes no mouse or keyboard from here. Deal with it at that computer; with QRDesk installed there, it can be used from here',
    w_slow: 'Nothing received for {n} s. The network may be slow.', w_stalled: 'Nothing received for {n} s. Input is paused.', w_now: 'Reconnect now',
    w_picture: 'Waiting for the picture…', w_picture_long: 'Still waiting for the other computer’s picture.', w_decoder: 'The picture got stuck. Recovering…',
    c_offline: 'The device is offline', c_not_ready: 'The server has not heard from that computer yet', c_refused: 'The connection was refused. Check at that computer that browser control is allowed', c_not_allowed: 'The server does not allow this connection', c_old_version: 'QRDesk on that computer is too old for browser control. Update it first',
    c_busy: 'The server has no room for another browser connection. Try again later', c_timeout: 'No answer from the other computer', c_no_link: 'That computer could not be reached: its network is in the way, or the server does not allow this connection', c_relay_not_listed: 'No relay server is available. Ask your administrator',
    c_expired: 'Your sign-in has expired. Sign in again', c_ended: 'The connection has ended: its permit ran out, or the device is no longer in your account', c_network: 'The connection was lost', c_switching: 'The other computer is switching users, or QRDesk is restarting there', c_host_closed: 'The other computer ended the connection', c_stopped: 'Sharing was stopped at the other computer. You can connect again when you need to', c_login_failed: 'The other computer did not let you in',
    c_web_refused: 'The other computer did not accept this browser sign-in. Connect again; if it keeps happening, check that its clock is right', c_web_off: 'Browser control is turned off on that computer. Turn on “Allow control of this device from a browser” there, under Settings › Incoming access › From a browser',
    c_web_id_list: 'That computer only accepts listed device IDs. A browser has none, so it cannot connect', c_web_kind: 'A browser can only control the screen, nothing else',
    c_bad_identity: 'The identity of the other computer could not be confirmed, so nothing was sent. Ask your administrator', c_tampered: 'Data arrived incomplete or changed. The connection was closed', c_protocol: 'The other computer sent something that makes no sense. The connection was closed',
    c_no_decoder: 'This browser cannot play the picture. Use the latest Chrome, Edge or Safari', c_broken: 'Something went wrong in this page. Reload it and try again',
    e_wrong_credentials: 'Wrong account or password', e_locked: 'Too many wrong attempts. Try again later', e_rate_limited: 'Too many requests. Try again later', e_not_allowed: 'The server does not allow this connection', e_empty: 'Enter the account and the password',
    e_wrong_code: 'The code is wrong or has been used. If you changed authenticators, use the new one', e_wrong_recovery: 'Wrong recovery code', e_wrong_bind_code: 'The setup code is wrong, or it has expired, was used, withdrawn or replaced by a newer one. Use the last one your administrator gave you', e_recovery_only: 'Too many wrong codes. For 24 hours only a recovery code works', e_totp_start_over: 'Too many wrong codes. Start the setup again: the setup code still works. Remove the entry you just added from the app',
    e_totp_not_enabled: 'This account has no authenticator now: none was set up, or an administrator turned it off. Ask an administrator for a setup code, set one up, then sign in', e_totp_already_enabled: 'This account has an authenticator already. Just sign in. To change phones, ask an administrator', e_totp_not_started: 'The setup has expired. Start again',
    e_totp_rebind: 'The old phone of this account was reported lost; its codes and recovery codes no longer work. Set up an authenticator again with a setup code or link from an administrator, then sign in',
    e_totp_must_bind: 'This account must be given two-step verification before it can sign in. Ask an administrator to turn it on or for a setup code, set one up, then sign in',
    e_totp_bind_here: 'The authenticator of this account was set up on another server and has to be set up again on this one. Ask an administrator for a setup code, set one up, then sign in',
    e_totp_unreadable: 'The server cannot read the two-step secret of this account. Sign in with a recovery code and tell an administrator',
    e_bind_maybe: 'Two-step verification may be on already, only the answer did not arrive. Keep the entry in the authenticator, go back to sign-in and try its 6 digits. If that works, it is on; an administrator can make new recovery codes in place of the ones you did not get. If not, set it up again from the start.',
    e_own_maybe: 'The new phone may work already; only the answer did not arrive. Do not delete the entry in the authenticator. Go back, sign in again and try the 6 digits of the new phone first, then those of the old one. If the new one works, get new recovery codes.', e_own_again: 'Too many wrong codes: please start again. The old phone still works; delete the entry just added on the new one', e_own_codes_maybe: 'No answer arrived: the old recovery codes may be void already and the new ones were not shown. Wait for the next 6 digits and get new ones again',
    e_use_console: 'As an administrator, change this under "My security" at the top right of the console', e_totp_code_required: 'Enter the 6 digits on the phone or a recovery code', e_target_changed: 'The account has just changed. Sign in again, then retry',
    e_not_signed_in: 'Your sign-in has expired. Sign in again', e_not_found: 'No such device', e_backup_server: 'This is the backup server; it does not offer browser control', e_unavailable: 'Browser connections are not available on this server',
    e_origin: 'Wrong address. Use the one your administrator gave you', e_csrf: 'Your sign-in has changed. Reload the page', e_network: 'The server cannot be reached', e_other: 'Server error. Try again later',
  },
};

/** Settings of this browser; nothing about the account or the devices. */
export const prefs = {
  get(k, d) { try { return localStorage.getItem('qrd.' + k) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem('qrd.' + k, v); } catch { /* private window */ } },
};

let lang = prefs.get('lang', /^zh/i.test(navigator.language) ? 'zh' : 'en');
if (!WORDS[lang]) lang = 'zh';

export const t = k => WORDS[lang][k] ?? k;
/** A code of the server or the session; an unknown one gives `fallback`. */
export const tc = (prefix, code, fallback) => WORDS[lang][prefix + code] ?? t(fallback);

/**
 * Why files ended or did not begin. A connection for files can fail for whatever any connection fails
 * for, and then those words are better than "connection lost", which is for what nobody can name.
 */
export function why(code) {
  code = { rate_limited: 'busy', server_busy: 'busy', replaced: 'busy' }[code] || code;
  const words = WORDS[lang];
  return words['f_' + code] ?? words['c_' + code] ?? words['e_' + code] ?? words.f_lost;
}

/** Fills in the words of the page. Always as text, never as markup. */
export function paint() {
  document.documentElement.lang = lang;
  for (const e of document.querySelectorAll('[data-t]')) e.textContent = t(e.dataset.t);
  for (const e of document.querySelectorAll('[data-title]')) { e.title = t(e.dataset.title); e.ariaLabel = e.title; }
  for (const e of document.querySelectorAll('[data-label]')) e.ariaLabel = t(e.dataset.label);
  for (const e of document.querySelectorAll('[data-hint]')) e.placeholder = t(e.dataset.hint);
}

export function otherLanguage() {
  lang = lang === 'zh' ? 'en' : 'zh';
  prefs.set('lang', lang);
  paint();
}
