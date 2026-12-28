// Carrying out what a session in WebAssembly wants done.

/**
 * Does what the session of `of` wants done, strictly in its order. Doing one thing may call the
 * session again: what comes of that belongs behind what still waits in `todo`. Encrypted messages are
 * numbered, and out of order the other side cannot open them.
 *
 * 严格按会话给出的次序执行。执行其中一项时可能又调用会话，新的结果必须排在还没执行的后面：加密消息带
 * 序号，次序一乱对方就解不开。
 */
export function drain(of, go) {
  const { s } = of;
  while (of.s && of.s === s) {
    if (!of.todo.length) of.todo.push(...s.take());
    if (!of.todo.length) return;
    go(of.todo.shift());
  }
}
