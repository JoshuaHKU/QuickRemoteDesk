/**
 * See [`core::Pace`].
 */
export class Pace {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        PaceFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_pace_free(ptr, 0);
    }
    constructor() {
        const ret = wasm.pace_new();
        this.__wbg_ptr = ret;
        PaceFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
    /**
     * @param {number} now
     * @param {number} ms
     */
    on_rtt(now, ms) {
        wasm.pace_on_rtt(this.__wbg_ptr, now, ms);
    }
    /**
     * @param {number} now
     * @param {boolean} hidden
     */
    on_tick(now, hidden) {
        wasm.pace_on_tick(this.__wbg_ptr, now, hidden);
    }
    /**
     * @param {number} now
     * @param {boolean} on
     */
    set_moving(now, on) {
        wasm.pace_set_moving(this.__wbg_ptr, now, on);
    }
    /**
     * @returns {number}
     */
    window() {
        const ret = wasm.pace_window(this.__wbg_ptr);
        return ret;
    }
}
if (Symbol.dispose) Pace.prototype[Symbol.dispose] = Pace.prototype.free;

/**
 * One connection's key: made before the server is asked for a ticket, used up by [`Session`].
 */
export class PageKey {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        PageKeyFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_pagekey_free(ptr, 0);
    }
    constructor() {
        const ret = wasm.pagekey_new();
        this.__wbg_ptr = ret;
        PageKeyFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
    /**
     * For `page_pk` of `/web/api/connect`.
     * @returns {string}
     */
    public() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.pagekey_public(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
}
if (Symbol.dispose) PageKey.prototype[Symbol.dispose] = PageKey.prototype.free;

export class Session {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        SessionFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_session_free(ptr, 0);
    }
    /**
     * @param {number} now
     */
    ask_files(now) {
        wasm.session_ask_files(this.__wbg_ptr, now);
    }
    /**
     * @param {number} now
     * @param {number} button
     * @param {boolean} down
     */
    button(now, button, down) {
        wasm.session_button(this.__wbg_ptr, now, button, down);
    }
    /**
     * @param {number} now
     */
    cancel_file(now) {
        wasm.session_cancel_file(this.__wbg_ptr, now);
    }
    /**
     * Is the connection still there, now that the network or the computer is back?
     * @param {number} now
     */
    check(now) {
        wasm.session_check(this.__wbg_ptr, now);
    }
    /**
     * @param {number} now
     * @param {number} key
     */
    fetch(now, key) {
        wasm.session_fetch(this.__wbg_ptr, now, key);
    }
    /**
     * @param {number} now
     * @param {Uint8Array | number[]} data
     */
    file_data(now, data) {
        const val2 = +now;
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_file_data(this.__wbg_ptr, val2, ptr0, len0);
    }
    /**
     * @param {number} now
     */
    fit(now) {
        wasm.session_fit(this.__wbg_ptr, now);
    }
    /**
     * @returns {boolean}
     */
    is_locking() {
        const ret = wasm.session_is_locking(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * @param {number} now
     * @param {string} code
     * @param {boolean} down
     * @param {boolean} caps
     * @param {boolean} num
     * @param {boolean} altgr
     */
    key(now, code, down, caps, num, altgr) {
        const val2 = +now;
        const val3 = +down;
        const val4 = +caps;
        const val5 = +num;
        const val6 = +altgr;
        const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_key(this.__wbg_ptr, val2, ptr0, len0, val3, val4, val5, val6);
    }
    leave() {
        wasm.session_leave(this.__wbg_ptr);
    }
    /**
     * @param {number} now
     */
    list_files(now) {
        wasm.session_list_files(this.__wbg_ptr, now);
    }
    /**
     * @param {number} now
     */
    lock_and_leave(now) {
        wasm.session_lock_and_leave(this.__wbg_ptr, now);
    }
    /**
     * @returns {boolean}
     */
    may_fetch() {
        const ret = wasm.session_may_fetch(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * @param {number} x
     * @param {number} y
     */
    mouse_move(x, y) {
        wasm.session_mouse_move(this.__wbg_ptr, x, y);
    }
    /**
     * `peer`, `nonce`: from the server's `peer` message. `options`, all of them optional:
     * `name`, `local` (`mac`, `windows`), `codecs` (names this browser decodes, separated by
     * commas), `quality`, `fps`, `keep`, `view_only`, `touch` (`pad`, `direct`), `width`,
     * `height`, `display`, `swap`, `clipboard`, `kept` (`view_state` of the last one). With `token` it is a connection for files, and only
     * `name` counts.
     * @param {number} now
     * @param {PageKey} key
     * @param {string} server_pk
     * @param {string} target
     * @param {string} peer
     * @param {string} nonce
     * @param {any} options
     */
    constructor(now, key, server_pk, target, peer, nonce, options) {
        const val6 = +now;
        let ptr0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4;
        try {
            _assertClass(key, PageKey);
            ptr0 = key.__destroy_into_raw();
            ptr1 = passStringToWasm0(server_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = passStringToWasm0(target, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
            ptr3 = passStringToWasm0(peer, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len3 = WASM_VECTOR_LEN;
            ptr4 = passStringToWasm0(nonce, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len4 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr4) { wasm.__wbindgen_free(ptr4, len4 * 1, 1); }
            if (ptr3) { wasm.__wbindgen_free(ptr3, len3 * 1, 1); }
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) wasm.__wbg_pagekey_free(ptr0, 1);
            throw e;
        }
        const ret = wasm.session_new(val6, ptr0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, options);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        this.__wbg_ptr = ret[0];
        SessionFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
    /**
     * @param {number} now
     * @param {number} queue
     * @param {boolean} decoded
     */
    on_decoder(now, queue, decoded) {
        wasm.session_on_decoder(this.__wbg_ptr, now, queue, decoded);
    }
    /**
     * @param {number} now
     */
    on_decoder_error(now) {
        wasm.session_on_decoder_error(this.__wbg_ptr, now);
    }
    /**
     * @param {number} now
     * @param {number} buffered
     * @param {number} window
     */
    on_files_tick(now, buffered, window) {
        wasm.session_on_files_tick(this.__wbg_ptr, now, buffered, window);
    }
    /**
     * @param {number} now
     * @param {Uint8Array | number[]} frame
     */
    on_frame(now, frame) {
        const val2 = +now;
        const ptr0 = passArray8ToWasm0(frame, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_on_frame(this.__wbg_ptr, val2, ptr0, len0);
    }
    /**
     * @param {number} now
     */
    on_quick_tick(now) {
        wasm.session_on_quick_tick(this.__wbg_ptr, now);
    }
    /**
     * @param {number} now
     */
    on_tick(now) {
        wasm.session_on_tick(this.__wbg_ptr, now);
    }
    /**
     * @param {boolean} to_browser
     */
    open_folder(to_browser) {
        wasm.session_open_folder(this.__wbg_ptr, to_browser);
    }
    /**
     * @param {number} now
     * @param {string} password
     */
    password(now, password) {
        const val2 = +now;
        const ptr0 = passStringToWasm0(password, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_password(this.__wbg_ptr, val2, ptr0, len0);
    }
    /**
     * @param {number} now
     * @param {string} text
     * @param {string} code
     */
    paste(now, text, code) {
        const val3 = +now;
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        wasm.session_paste(this.__wbg_ptr, val3, ptr0, len0, ptr1, len1);
    }
    /**
     * @param {number} now
     * @param {string} text
     */
    paste_text(now, text) {
        const val2 = +now;
        const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_paste_text(this.__wbg_ptr, val2, ptr0, len0);
    }
    release() {
        wasm.session_release(this.__wbg_ptr);
    }
    /**
     * @param {number} width
     * @param {number} height
     * @param {number} covered
     */
    set_area(width, height, covered) {
        wasm.session_set_area(this.__wbg_ptr, width, height, covered);
    }
    /**
     * @param {boolean} on
     */
    set_clipboard(on) {
        wasm.session_set_clipboard(this.__wbg_ptr, on);
    }
    /**
     * @param {number} now
     * @param {number} n
     */
    set_fps(now, n) {
        wasm.session_set_fps(this.__wbg_ptr, now, n);
    }
    /**
     * @param {number} now
     * @param {boolean} hidden
     */
    set_hidden(now, hidden) {
        wasm.session_set_hidden(this.__wbg_ptr, now, hidden);
    }
    /**
     * @param {boolean} on
     */
    set_hold(on) {
        wasm.session_set_hold(this.__wbg_ptr, on);
    }
    /**
     * @param {boolean} on
     */
    set_keep(on) {
        wasm.session_set_keep(this.__wbg_ptr, on);
    }
    /**
     * @param {boolean} on
     */
    set_moving(on) {
        wasm.session_set_moving(this.__wbg_ptr, on);
    }
    /**
     * @param {string} q
     */
    set_quality(q) {
        const ptr0 = passStringToWasm0(q, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_set_quality(this.__wbg_ptr, ptr0, len0);
    }
    /**
     * @param {boolean} on
     */
    set_right(on) {
        wasm.session_set_right(this.__wbg_ptr, on);
    }
    /**
     * @param {boolean} swap
     */
    set_swap(swap) {
        wasm.session_set_swap(this.__wbg_ptr, swap);
    }
    /**
     * @param {string} mode
     */
    set_touch(mode) {
        const ptr0 = passStringToWasm0(mode, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_set_touch(this.__wbg_ptr, ptr0, len0);
    }
    /**
     * @param {number} now
     * @param {number} width
     * @param {number} height
     */
    set_view(now, width, height) {
        wasm.session_set_view(this.__wbg_ptr, now, width, height);
    }
    /**
     * @param {boolean} on
     */
    set_view_only(on) {
        wasm.session_set_view_only(this.__wbg_ptr, on);
    }
    soft_compose() {
        wasm.session_soft_compose(this.__wbg_ptr);
    }
    /**
     * @param {number} now
     * @param {string} value
     */
    soft_composed(now, value) {
        const val2 = +now;
        const ptr0 = passStringToWasm0(value, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_soft_composed(this.__wbg_ptr, val2, ptr0, len0);
    }
    soft_converts() {
        wasm.session_soft_converts(this.__wbg_ptr);
    }
    /**
     * @param {number} now
     */
    soft_finish(now) {
        wasm.session_soft_finish(this.__wbg_ptr, now);
    }
    /**
     * @param {number} now
     * @param {string} value
     * @param {boolean} composing
     */
    soft_input(now, value, composing) {
        const val2 = +now;
        const val3 = +composing;
        const ptr0 = passStringToWasm0(value, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_soft_input(this.__wbg_ptr, val2, ptr0, len0, val3);
    }
    /**
     * `shift`: of a real keyboard.
     * @param {number} now
     * @param {string} code
     * @param {boolean} shift
     */
    soft_key(now, code, shift) {
        const val2 = +now;
        const val3 = +shift;
        const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_soft_key(this.__wbg_ptr, val2, ptr0, len0, val3);
    }
    /**
     * @param {boolean} converts
     */
    soft_learn(converts) {
        wasm.session_soft_learn(this.__wbg_ptr, converts);
    }
    /**
     * @returns {boolean}
     */
    soft_learned() {
        const ret = wasm.session_soft_learned(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * 0 Ctrl, 1 Meta, 2 Alt, 3 Shift.
     * @param {number} now
     * @param {number} i
     */
    soft_modifier(now, i) {
        wasm.session_soft_modifier(this.__wbg_ptr, now, i);
    }
    /**
     * @param {number} now
     * @param {boolean} open
     */
    soft_open(now, open) {
        wasm.session_soft_open(this.__wbg_ptr, now, open);
    }
    /**
     * @param {number} now
     * @returns {boolean}
     */
    soft_ready(now) {
        const ret = wasm.session_soft_ready(this.__wbg_ptr, now);
        return ret !== 0;
    }
    /**
     * @param {number} now
     * @param {string} what
     */
    special(now, what) {
        const val2 = +now;
        const ptr0 = passStringToWasm0(what, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_special(this.__wbg_ptr, val2, ptr0, len0);
    }
    /**
     * Codec, pictures and bytes since the beginning, frames waiting, decoders thrown away, the
     * device's system and version.
     * @returns {Array<any>}
     */
    stats() {
        const ret = wasm.session_stats(this.__wbg_ptr);
        return ret;
    }
    stop_typing() {
        wasm.session_stop_typing(this.__wbg_ptr);
    }
    /**
     * @param {number} now
     * @param {number} i
     */
    switch_display(now, i) {
        wasm.session_switch_display(this.__wbg_ptr, now, i);
    }
    /**
     * Actions as arrays: the name, then its values.
     * @returns {Array<any>}
     */
    take() {
        const ret = wasm.session_take(this.__wbg_ptr);
        return ret;
    }
    /**
     * @param {string} t
     */
    text(t) {
        const ptr0 = passStringToWasm0(t, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_text(this.__wbg_ptr, ptr0, len0);
    }
    /**
     * `phase`: 0 start, 1 move, 2 end, 3 cancel. `points`: number, x and y of every finger that
     * is down now.
     * @param {number} now
     * @param {number} phase
     * @param {Float64Array | number[]} points
     */
    touch(now, phase, points) {
        const val2 = +now;
        const val3 = +phase;
        const ptr0 = passArrayF64ToWasm0(points, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_touch(this.__wbg_ptr, val2, val3, ptr0, len0);
    }
    /**
     * @param {number} now
     * @param {string} code
     */
    two_factor(now, code) {
        const val2 = +now;
        const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_two_factor(this.__wbg_ptr, val2, ptr0, len0);
    }
    /**
     * @param {number} now
     * @param {string} text
     */
    type_text(now, text) {
        const val2 = +now;
        const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_type_text(this.__wbg_ptr, val2, ptr0, len0);
    }
    /**
     * @param {number} now
     * @param {string} name
     * @param {number} size
     */
    upload(now, name, size) {
        const val2 = +now;
        const val3 = +size;
        const ptr0 = passStringToWasm0(name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.session_upload(this.__wbg_ptr, val2, ptr0, len0, val3);
    }
    /**
     * For `kept`; empty if there was no picture.
     * @returns {Float64Array}
     */
    view_state() {
        const ret = wasm.session_view_state(this.__wbg_ptr);
        var v1 = getArrayF64FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 8, 8);
        return v1;
    }
    /**
     * @param {number} now
     * @param {number} dx
     * @param {number} dy
     */
    wheel(now, dx, dy) {
        wasm.session_wheel(this.__wbg_ptr, now, dx, dy);
    }
}
if (Symbol.dispose) Session.prototype[Symbol.dispose] = Session.prototype.free;

/**
 * The largest file that goes there, and the largest that is fetched.
 * @returns {Float64Array}
 */
export function file_limits() {
    const ret = wasm.file_limits();
    var v1 = getArrayF64FromWasm0(ret[0], ret[1]).slice();
    wasm.__wbindgen_free(ret[0], ret[1] * 8, 8);
    return v1;
}

/**
 * A QR code for the authenticator app: the side, then the modules row by row, 1 = dark. Made
 * here, so the secret goes nowhere else.
 *
 * 给验证器应用扫的二维码，在本地生成，密钥不经过任何别处。
 * @param {string} text
 * @returns {Uint8Array | undefined}
 */
export function qr(text) {
    const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.qr(ptr0, len0);
    let v2;
    if (ret[0] !== 0) {
        v2 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
    }
    return v2;
}

/**
 * Milliseconds until the next try, or `undefined`: do not try by yourself.
 * @param {string} code
 * @param {number} attempt
 * @param {boolean} again
 * @returns {number | undefined}
 */
export function retry_after(code, attempt, again) {
    const val2 = +attempt;
    const val3 = +again;
    const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.retry_after(ptr0, len0, val2, val3);
    return ret === Number.MAX_SAFE_INTEGER ? undefined : ret;
}

/**
 * What to do with a `keydown`: `keys`, `leave`, or the key to press at once.
 * @param {string} code
 * @param {string} key
 * @param {number} key_code
 * @param {boolean} composing
 * @param {boolean} chord
 * @param {boolean} open
 * @returns {string}
 */
export function route(code, key, key_code, composing, chord, open) {
    let deferred7_0;
    let deferred7_1;
    try {
        const val3 = +key_code;
        const val4 = +composing;
        const val5 = +chord;
        const val6 = +open;
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.route(ptr0, len0, ptr1, len1, val3, val4, val5, val6);
        deferred7_0 = ret[0];
        deferred7_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred7_0, deferred7_1, 1);
    }
}

/**
 * How many characters typing this would be, how often Enter is pressed, and the most there may
 * be.
 * @param {string} text
 * @returns {Uint32Array}
 */
export function typing_plan(text) {
    const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.typing_plan(ptr0, len0);
    var v2 = getArrayU32FromWasm0(ret[0], ret[1]).slice();
    wasm.__wbindgen_free(ret[0], ret[1] * 4, 4);
    return v2;
}
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg_Error_208446807d0d1e30: function(arg0, arg1) {
            const ret = Error(getStringFromWasm0(arg0, arg1));
            return ret;
        },
        __wbg___wbindgen_boolean_get_4f1baf9a00be3c74: function(arg0) {
            const v = arg0;
            const ret = typeof(v) === 'boolean' ? v : undefined;
            return isLikeNone(ret) ? 0xFFFFFF : ret ? 1 : 0;
        },
        __wbg___wbindgen_is_function_741ff2bb612836f5: function(arg0) {
            const ret = typeof(arg0) === 'function';
            return ret;
        },
        __wbg___wbindgen_is_object_8b968c3ab8e96595: function(arg0) {
            const val = arg0;
            const ret = typeof(val) === 'object' && val !== null;
            return ret;
        },
        __wbg___wbindgen_is_string_fc456fee5d3317de: function(arg0) {
            const ret = typeof(arg0) === 'string';
            return ret;
        },
        __wbg___wbindgen_is_undefined_be5b34249ff1fc15: function(arg0) {
            const ret = arg0 === undefined;
            return ret;
        },
        __wbg___wbindgen_number_get_934b640d0889af78: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'number' ? obj : undefined;
            getDataViewMemory0().setFloat64((arg0 >>> 0) + 8 * 1, isLikeNone(ret) ? 0 : ret, true);
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, !isLikeNone(ret), true);
        },
        __wbg___wbindgen_string_get_7ce8eee7fd327545: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'string' ? obj : undefined;
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 1, len1, true);
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_throw_4c88d8bf264fd984: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg_call_a410eb4b59ed5965: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = arg0.call(arg1, arg2);
            return ret;
        }, arguments); },
        __wbg_crypto_23f565a907d30078: function(arg0) {
            const ret = arg0.crypto;
            return ret;
        },
        __wbg_getRandomValues_d2908e0b99612b91: function() { return handleError(function (arg0, arg1) {
            arg0.getRandomValues(arg1);
        }, arguments); },
        __wbg_get_2080c49015e35254: function() { return handleError(function (arg0, arg1) {
            const ret = Reflect.get(arg0, arg1);
            return ret;
        }, arguments); },
        __wbg_length_186163212ffe79c3: function(arg0) {
            const ret = arg0.length;
            return ret;
        },
        __wbg_length_5a8bb8abe1e54e15: function(arg0) {
            const ret = arg0.length;
            return ret;
        },
        __wbg_msCrypto_d5f06fad6bf1409b: function(arg0) {
            const ret = arg0.msCrypto;
            return ret;
        },
        __wbg_new_13de428334042d26: function(arg0) {
            const ret = new Uint8Array(arg0);
            return ret;
        },
        __wbg_new_22589e9be6cca455: function(arg0) {
            const ret = new Float64Array(arg0);
            return ret;
        },
        __wbg_new_37eb45aaf5eeb820: function() {
            const ret = new Array();
            return ret;
        },
        __wbg_new_from_slice_b8daf545a41c6aa0: function(arg0, arg1) {
            const ret = new Uint8Array(getArrayU8FromWasm0(arg0, arg1));
            return ret;
        },
        __wbg_new_with_length_01b143a7e5dd5a3e: function(arg0) {
            const ret = new Uint8Array(arg0 >>> 0);
            return ret;
        },
        __wbg_node_86166ff8ce1f2002: function(arg0) {
            const ret = arg0.node;
            return ret;
        },
        __wbg_process_91f425a63f58e399: function(arg0) {
            const ret = arg0.process;
            return ret;
        },
        __wbg_prototypesetcall_13162965d1fe7aa3: function(arg0, arg1, arg2) {
            Uint8Array.prototype.set.call(getArrayU8FromWasm0(arg0, arg1), arg2);
        },
        __wbg_prototypesetcall_a366c038a3918afa: function(arg0, arg1, arg2) {
            Float64Array.prototype.set.call(getArrayF64FromWasm0(arg0, arg1), arg2);
        },
        __wbg_push_c9f4893fc209f768: function(arg0, arg1) {
            const ret = arg0.push(arg1);
            return ret;
        },
        __wbg_randomFillSync_34b023059e3363de: function() { return handleError(function (arg0, arg1) {
            arg0.randomFillSync(arg1);
        }, arguments); },
        __wbg_require_9a7d8cc2e1d275c0: function() { return handleError(function () {
            const ret = module.require;
            return ret;
        }, arguments); },
        __wbg_static_accessor_GLOBAL_THIS_003ee833af9699fc: function() {
            const ret = typeof globalThis === 'undefined' ? undefined : globalThis;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_GLOBAL_e4293fb22cbe77da: function() {
            const ret = typeof global === 'undefined' ? undefined : global;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_SELF_53bb20457401453d: function() {
            const ret = typeof self === 'undefined' ? undefined : self;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_WINDOW_b5e0810bfecb7feb: function() {
            const ret = typeof window === 'undefined' ? undefined : window;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_subarray_58f388a9247ac0bb: function(arg0, arg1, arg2) {
            const ret = arg0.subarray(arg1 >>> 0, arg2 >>> 0);
            return ret;
        },
        __wbg_unshift_93c39d0fce6b241b: function(arg0, arg1) {
            const ret = arg0.unshift(arg1);
            return ret;
        },
        __wbg_versions_6e128a981b0df859: function(arg0) {
            const ret = arg0.versions;
            return ret;
        },
        __wbindgen_generic_0000000000000001: function(arg0) {
            // Cast intrinsic for `F64 -> Externref`.
            const ret = arg0;
            return ret;
        },
        __wbindgen_generic_0000000000000002: function(arg0, arg1) {
            // Cast intrinsic for `Ref(Slice(U8)) -> NamedExternref("Uint8Array")`.
            const ret = getArrayU8FromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_generic_0000000000000003: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            table.set(0, undefined);
            table.set(1024, undefined);
            table.set(1025, null);
            table.set(1026, true);
            table.set(1027, false);
        },
    };
    return {
        __proto__: null,
        "./qrd_web_bg.js": import0,
    };
}

const PaceFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_pace_free(ptr, 1));
const PageKeyFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_pagekey_free(ptr, 1));
const SessionFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_session_free(ptr, 1));

function addToExternrefTable0(obj) {
    const idx = wasm.__externref_table_alloc();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

function _assertClass(instance, klass) {
    if (!(instance instanceof klass)) {
        throw new Error(`expected instance of ${klass.name}`);
    }
}

function getArrayF64FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getFloat64ArrayMemory0().subarray(ptr / 8, ptr / 8 + len);
}

function getArrayU32FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint32ArrayMemory0().subarray(ptr / 4, ptr / 4 + len);
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

let cachedFloat64ArrayMemory0 = null;
function getFloat64ArrayMemory0() {
    if (cachedFloat64ArrayMemory0 === null || cachedFloat64ArrayMemory0.byteLength === 0) {
        cachedFloat64ArrayMemory0 = new Float64Array(wasm.memory.buffer);
    }
    return cachedFloat64ArrayMemory0;
}

function getStringFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

let cachedUint32ArrayMemory0 = null;
function getUint32ArrayMemory0() {
    if (cachedUint32ArrayMemory0 === null || cachedUint32ArrayMemory0.byteLength === 0) {
        cachedUint32ArrayMemory0 = new Uint32Array(wasm.memory.buffer);
    }
    return cachedUint32ArrayMemory0;
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_exn_store(idx);
    }
}

function isLikeNone(x) {
    return x === undefined || x === null;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passArrayF64ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 8, 8) >>> 0;
    getFloat64ArrayMemory0().set(arg, ptr / 8);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeFromExternrefTable0(idx) {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__externref_table_dealloc(idx);
    return value;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(bytes) {
    numBytesDecoded += bytes.length;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
        cachedTextDecoder.decode();
        numBytesDecoded = bytes.length;
    }
    return cachedTextDecoder.decode(bytes);
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedDataViewMemory0 = null;
    cachedFloat64ArrayMemory0 = null;
    cachedUint32ArrayMemory0 = null;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

let __wbg_init_promise;
async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;
    if (__wbg_init_promise === undefined) {
        __wbg_init_promise = __wbg_init_once(module_or_path);
        __wbg_init_promise.catch(() => { __wbg_init_promise = undefined; });
    }
    return __wbg_init_promise;
}

async function __wbg_init_once(module_or_path) {

    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('qrd_web_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
