// b86 (doc 92 §J J2): the change-password dialog shared by the desktop
// account tab and the Android settings page. The logic -- validation, the
// request, the aftermath -- was already platform-independent; the phone was
// only missing the entry point.
//
// 桌面账号页与安卓设置页共用的改密对话框；校验、请求与善后逻辑本就平台无关，手机缺
// 的只是入口。
import 'package:flutter/material.dart';
import 'package:get/get.dart';

import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_account.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/login.dart';

/// b31: change the signed-in account's password. The server signs out every
/// session of the account on success, so this device signs out too and a box
/// offers to sign in with the new password.
///
/// b86: moved here (doc 92 §J J2) so the Android settings page can open the
/// same dialog.
///
/// b31：修改已登录账号的密码。成功时服务端会登出该账号的全部会话，本机也随之登出，
/// 并弹出说明框，可从那里用新密码登录。
///
/// b86：迁到此共享文件（文档 92 §J J2），让 Android 设置页能打开同一个对话框。
void showChangePasswordDialog() {
  final cur = TextEditingController();
  final next = TextEditingController();
  final confirm = TextEditingController();
  String? err;
  var busy = false;
  // However the dialog went: Cancel, Escape, or taken away by something else.
  // 不管对话框怎样关掉：取消、Esc，或被别处收走。
  var closed = false;
  gFFI.dialogManager.show((setState, close, context) {
    String msg(String key) => translate(key)
        .replaceAll('{n}', '$kQrdMinPasswordLen')
        .replaceAll('{e}', gFFI.userModel.lastPasswordError);

    submit() async {
      if (busy) return;
      final bad = validatePasswordChange(cur.text, next.text, confirm.text);
      if (bad != null) {
        setState(() => err = msg(bad));
        return;
      }
      setState(() {
        busy = true;
        err = null;
      });
      final r = await gFFI.userModel.changePassword(cur.text, next.text);
      busy = false;
      // b86 (doc 92 §J J2): ok and signedOut both sign this device out, also
      // when the dialog was closed during the request: the tokens are gone
      // all the same. Every other result stays in the form with its message.
      // `ok` 和 `signedOut` 都登出本机；请求期间对话框已关掉也一样，因为令牌已经失效。
      // 其余结果留在表单里显示对应消息。
      if (qrdPasswordResultClosesDialog(r)) {
        if (!closed) close();
        // Every token of the account is gone (or this one already was).
        // 该账号的令牌已全部失效（或本机这个早已失效）。
        await gFFI.userModel.logOut();
        if (r == QrdPasswordResult.ok) {
          gFFI.dialogManager.show((_, close2, __) => CustomAlertDialog(
                title: Text(translate('qrd_change_password')),
                content: Text(translate(passwordResultKey(r))),
                actions: [
                  dialogButton('Close', isOutline: true, onPressed: close2),
                  dialogButton('Login', onPressed: () {
                    close2();
                    loginDialog();
                  }),
                ],
                onCancel: close2,
              ));
        } else {
          showToast(translate(passwordResultKey(r)));
        }
      } else if (!closed) {
        setState(() => err = msg(passwordResultKey(r)));
      }
    }

    return CustomAlertDialog(
      title: Text(translate('qrd_change_password')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 380, maxWidth: 420),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // reRequestFocus: as in the sign-in dialog, Android's secure
            // keyboard takes the focus away.
            // 与登录框相同：安卓的安全键盘会抢走焦点。
            PasswordWidget(
                controller: cur,
                reRequestFocus: true,
                title: 'qrd_pw_current',
                hintText: ''),
            const SizedBox(height: 8),
            PasswordWidget(
                controller: next,
                autoFocus: false,
                reRequestFocus: true,
                title: 'qrd_pw_new',
                hintText: ''),
            const SizedBox(height: 8),
            PasswordWidget(
                controller: confirm,
                autoFocus: false,
                reRequestFocus: true,
                title: 'qrd_pw_confirm',
                hintText: ''),
            const SizedBox(height: 8),
            Text(msg('qrd_pw_err_short'),
                style: TextStyle(
                    fontSize: 12, color: Theme.of(context).hintColor)),
            if (err != null)
              Text(err!, style: const TextStyle(color: Colors.red))
                  .marginOnly(top: 8),
            if (busy) const LinearProgressIndicator().marginOnly(top: 8),
          ],
        ),
      ),
      actions: [
        dialogButton('Cancel', onPressed: close, isOutline: true),
        dialogButton('OK', onPressed: busy ? null : submit),
      ],
      onSubmit: submit,
      onCancel: close,
    );
  }).whenComplete(() {
    closed = true;
    // The fields are still there until the next frame.
    // 输入框到下一帧才拆掉。
    WidgetsBinding.instance.addPostFrameCallback((_) {
      cur.dispose();
      next.dispose();
      confirm.dispose();
    });
  });
}
