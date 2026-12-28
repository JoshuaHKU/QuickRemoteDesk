import 'dart:async';
import 'dart:convert';

import 'package:bot_toast/bot_toast.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/hbbs/hbbs.dart';
import 'package:flutter_hbb/common/qrd/qrd_account.dart';
import 'package:flutter_hbb/models/ab_model.dart';
import 'package:get/get.dart';

import '../common.dart';
import '../utils/http_service.dart' as http;
import 'model.dart';
import 'platform_model.dart';

bool refreshingUser = false;

class UserModel {
  final RxString userName = ''.obs;
  final RxString displayName = ''.obs;
  final RxString avatar = ''.obs;
  final RxBool isAdmin = false.obs;
  final RxString networkError = ''.obs;
  // True when networkError carries a server-reported error rather than a
  // connectivity failure; netWorkErrorWidget hides the network tip then.
  final RxBool networkErrorFromServer = false.obs;
  bool get isLogin => userName.isNotEmpty;
  String get displayNameOrUserName =>
      displayName.value.trim().isEmpty ? userName.value : displayName.value;
  String get accountLabelWithHandle {
    final username = userName.value.trim();
    if (username.isEmpty) {
      return '';
    }
    final preferred = displayName.value.trim();
    if (preferred.isEmpty || preferred == username) {
      return username;
    }
    return '$preferred (@$username)';
  }

  WeakReference<FFI> parent;

  UserModel(this.parent) {
    userName.listen((p0) {
      // When user name becomes empty, show login button
      // When user name becomes non-empty:
      //  For _updateLocalUserInfo, network error will be set later
      //  For login success, should clear network error
      networkError.value = '';
    });
  }

  void refreshCurrentUser() async {
    if (bind.isDisableAccount()) return;
    networkError.value = '';
    networkErrorFromServer.value = false;
    final token = bind.mainGetLocalOption(key: 'access_token');
    if (token == '') {
      await updateOtherModels();
      return;
    }
    _updateLocalUserInfo();
    final url = await bind.mainGetApiServer();
    final body = {
      'id': await bind.mainGetMyId(),
      'uuid': await bind.mainGetUuid()
    };
    if (refreshingUser) return;
    try {
      refreshingUser = true;
      final http.Response response;
      try {
        response = await http.post(Uri.parse('$url/api/currentUser'),
            headers: {
              'Content-Type': 'application/json',
              'Authorization': 'Bearer $token'
            },
            body: json.encode(body));
      } catch (e) {
        networkError.value = e.toString();
        rethrow;
      }
      refreshingUser = false;
      final status = response.statusCode;
      if (status == 401 || status == 400) {
        reset(resetOther: status == 401);
        return;
      }
      final data = json.decode(decode_http_response(response));
      final error = data['error'];
      if (error != null) {
        // The only failure known to come from the server itself, so the
        // check-your-network tip does not apply. Flag before the message is
        // set in the catch below so rebuilds read a consistent pair.
        networkErrorFromServer.value = true;
        throw error;
      }

      final user = UserPayload.fromJson(data);
      _parseAndUpdateUser(user);
    } catch (e) {
      debugPrint('Failed to refreshCurrentUser: $e');
      // Surface failures in the address book / group tabs, which offer a
      // retry. Anything not flagged above -- transport errors, non-JSON or
      // unexpected-schema bodies (e.g. a filter's block page) -- keeps the
      // check-your-network tip.
      if (networkError.value.isEmpty) {
        networkError.value = e.toString();
      }
    } finally {
      refreshingUser = false;
      await updateOtherModels();
    }
  }

  static Map<String, dynamic>? getLocalUserInfo() {
    final userInfo = bind.mainGetLocalOption(key: 'user_info');
    if (userInfo == '') {
      return null;
    }
    try {
      return json.decode(userInfo);
    } catch (e) {
      debugPrint('Failed to get local user info: ${e.runtimeType}');
    }
    return null;
  }

  _updateLocalUserInfo() {
    final userInfo = getLocalUserInfo();
    if (userInfo != null) {
      userName.value = (userInfo['name'] ?? '').toString();
      displayName.value = (userInfo['display_name'] ?? '').toString();
      avatar.value = (userInfo['avatar'] ?? '').toString();
    }
  }

  Future<void> reset({bool resetOther = false}) async {
    await bind.mainSetLocalOption(key: 'access_token', value: '');
    await bind.mainSetLocalOption(key: 'qrd-rdv-token', value: '');
    await bind.mainSetLocalOption(key: 'qrd-rdv-proof', value: '');
    await bind.mainSetLocalOption(key: 'user_info', value: '');
    if (resetOther) {
      await gFFI.abModel.reset();
    }
    // The tokens are gone either way: drop the account's roster too, so peer
    // cards stop showing its device names.
    gFFI.serverPeersModel.reset();
    userName.value = '';
    displayName.value = '';
    avatar.value = '';
  }

  _parseAndUpdateUser(UserPayload user) {
    userName.value = user.name;
    displayName.value = user.displayName;
    avatar.value = user.avatar;
    isAdmin.value = user.isAdmin;
    bind.mainSetLocalOption(key: 'user_info', value: jsonEncode(user));
    if (isWeb) {
      // ugly here, tmp solution
      bind.mainSetLocalOption(key: 'verifier', value: user.verifier ?? '');
    }
  }

  // update ab and group status
  static Future<void> updateOtherModels() async {
    await Future.wait([
      gFFI.abModel.pullAb(force: ForcePullAb.listAndCurrent, quiet: false),
    ]);
    // LOCAL FORK (109): refresh the device roster -- and through it fill the
    // address book -- at startup and sign-in, not only when its panel opens.
    // Not awaited: the sign-in dialog waits on this function, and a slow ID
    // server must not hold it open.
    unawaited(gFFI.serverPeersModel.pull(quiet: true));
    gFFI.serverPeersModel.ensureAutoRefresh();
  }

  Future<void> logOut({String? apiServer}) async {
    final tag = gFFI.dialogManager.showLoading(translate('Waiting'));
    try {
      final url = apiServer ?? await bind.mainGetApiServer();
      final authHeaders = getHttpHeaders();
      authHeaders['Content-Type'] = "application/json";
      await http
          .post(Uri.parse('$url/api/logout'),
              body: jsonEncode({
                'id': await bind.mainGetMyId(),
                'uuid': await bind.mainGetUuid(),
              }),
              headers: authHeaders)
          .timeout(Duration(seconds: 2));
    } catch (e) {
      debugPrint("request /api/logout failed: err=$e");
    } finally {
      await reset(resetOther: true);
      gFFI.dialogManager.dismissByTag(tag);
      // Unbind this device from the account even when /api/logout failed.
      notifyQrdBind('unbind');
    }
  }

  /// legacy 1.8: keep the credentials of a successful login. The
  /// rdv_token is what signalling carries; then bind this device to the account.
  static Future<void> storeLoginTokens(LoginResponse resp) async {
    await bind.mainSetLocalOption(
        key: 'access_token', value: resp.access_token ?? '');
    await bind.mainSetLocalOption(
        key: 'qrd-rdv-token', value: resp.rdv_token ?? '');
    // Send one-time proofs instead of the raw rdv token.
    await bind.mainSetLocalOption(
        key: 'qrd-rdv-proof', value: resp.rdv_proof == 'p1' ? 'p1' : '');
    unawaited(_releaseKeyThenBind());
  }

  /// Doc 72 §6.4: a device whose new key waits is told to sign in again, so signing in releases the
  /// key. Nothing is sent unless one waits; why it did not work is said by the button of
  /// [QrdKeyPendingBanner].
  static Future<void> _releaseKeyThenBind() async {
    if (qrdReleasesKeyAfterLogin()) {
      try {
        await bind.mainGetCommon(key: 'qrd-key-release');
      } catch (e) {
        debugPrint('releasing the key failed: $e');
      }
    }
    notifyQrdBind('bind');
  }

  /// Bind / unbind this device (signed by the device key) right away (desktop: via `--server`, which
  /// holds the device key). Fire and forget: the intent is recorded first and
  /// replayed on the signed heartbeat until the server confirms it.
  static void notifyQrdBind(String action) {
    // iOS is never a controlled device; Android binds in-process.
    if (isWeb || isIOS) return;
    bind.mainGetCommon(key: 'qrd-bind:$action').then((r) {
      // debugPrint('qrd-bind $action: $r'); // field-test only
    }).catchError((e) {
      debugPrint('qrd-bind $action failed: $e');
    });
  }

  /// Doc 72 §6.4: the account has just released this device's new key, which removed the binding.
  static void bindAgain() => notifyQrdBind('bind');

  /// b31: change this account's password (`POST /api/password`, sealed like
  /// login when a server key is set). The server signs every session of the
  /// account out on success, this one included. Never throws.
  Future<QrdPasswordResult> changePassword(String current, String next) async {
    Map<String, dynamic> r;
    try {
      final req = jsonEncode({'old_password': current, 'new_password': next});
      if (!isWeb && (await bind.mainGetOption(key: 'key')).isNotEmpty) {
        // Same entry point as the sealed login; the prefix selects the endpoint.
        r = jsonDecode(await bind.mainQrdLogin(reqJson: 'qrd-password\n$req'));
      } else {
        final url = await bind.mainGetApiServer();
        final headers = getHttpHeaders();
        headers['Content-Type'] = 'application/json';
        final resp = await http
            .post(Uri.parse('$url/api/password'), headers: headers, body: req)
            .timeout(const Duration(seconds: 15));
        Map body = {};
        try {
          final v = jsonDecode(decode_http_response(resp));
          if (v is Map) body = v;
        } catch (_) {}
        r = {
          'status': resp.statusCode,
          if (body['ok'] == true) 'ok': true,
          if (body['error'] != null) 'error': '${body['error']}',
        };
      }
    } catch (e) {
      debugPrint('change password: $e');
      r = {'status': 0, 'error': '$e'};
    }
    final result = classifyPasswordReply(r);
    if (result == QrdPasswordResult.failed) {
      debugPrint('change password failed: ${r['error']}');
      lastPasswordError = (r['error'] ?? '').toString();
    }
    return result;
  }

  /// Raw server error of the last failed [changePassword], for `{e}`.
  String lastPasswordError = '';

  /// throw [RequestException]
  Future<LoginResponse> login(LoginRequest loginRequest) async {
    // legacy 1.8: with a server key the request is sealed to it.
    if (!isWeb && (await bind.mainGetOption(key: 'key')).isNotEmpty) {
      return _loginSealed(loginRequest);
    }
    final url = await bind.mainGetApiServer();
    final resp = await http.post(Uri.parse('$url/api/login'),
        body: jsonEncode(loginRequest.toJson()));

    final Map<String, dynamic> body;
    try {
      body = jsonDecode(decode_http_response(resp));
    } catch (e) {
      debugPrint("login: jsonDecode resp body failed: ${e.toString()}");
      if (resp.statusCode != 200) {
        BotToast.showText(
            contentColor: Colors.red, text: 'HTTP ${resp.statusCode}');
      }
      rethrow;
    }
    if (resp.statusCode != 200) {
      throw RequestException(resp.statusCode, body['error'] ?? '');
    }
    if (body['error'] != null) {
      throw RequestException(0, body['error']);
    }

    return getLoginResponseFromAuthBody(body);
  }

  Future<LoginResponse> _loginSealed(LoginRequest loginRequest) async {
    final raw =
        await bind.mainQrdLogin(reqJson: jsonEncode(loginRequest.toJson()));
    final Map<String, dynamic> body = jsonDecode(raw);
    final error = body['error'];
    if (error != null) {
      throw RequestException(
          0, error == 'Stale request' ? 'qrd_err_stale_request' : '$error');
    }
    return getLoginResponseFromAuthBody(body);
  }

  LoginResponse getLoginResponseFromAuthBody(Map<String, dynamic> body) {
    final LoginResponse loginResponse;
    try {
      loginResponse = LoginResponse.fromJson(body);
    } catch (e) {
      debugPrint("login: jsonDecode LoginResponse failed: ${e.toString()}");
      rethrow;
    }

    final isLogInDone = loginResponse.type == HttpType.kAuthResTypeToken &&
        loginResponse.access_token != null;
    if (isLogInDone && loginResponse.user != null) {
      _parseAndUpdateUser(loginResponse.user!);
    }

    return loginResponse;
  }

  /// Throws on network failures, non-success responses, and invalid response
  /// data. Returns an empty list when no API server is configured or a
  /// successful response contains no third-party login options.
  static Future<List<dynamic>> queryOidcLoginOptions() async {
    final url = await bind.mainGetApiServer();
    if (url.trim().isEmpty) return [];
    final resp = await http.get(Uri.parse('$url/api/login-options'));
    const successStatusCodeStart = 200;
    const successStatusCodeEnd = 300;
    if (resp.statusCode < successStatusCodeStart ||
        resp.statusCode >= successStatusCodeEnd) {
      throw RequestException(
          resp.statusCode, resp.reasonPhrase ?? 'Request failed');
    }
    final List<String> ops = [];
    for (final item in jsonDecode(resp.body)) {
      ops.add(item as String);
    }
    for (final item in ops) {
      if (item.startsWith('common-oidc/')) {
        return jsonDecode(item.substring('common-oidc/'.length));
      }
    }
    return ops
        .where((item) => item.startsWith('oidc/'))
        .map((item) => {'name': item.substring('oidc/'.length)})
        .toList();
  }
}

/// Doc 89f 3b: whether signing in releases a waiting device key here. The desktop asks `--server`,
/// which holds the key; Android holds it in this process. Not on iOS or the web, which are never
/// controlled. The arguments are for tests.
///
/// 文档 89f 3b：在这里登录是否放行待放行的设备密钥。桌面经持有密钥的 `--server`；安卓在本进程。
/// iOS 和网页从不被控，不放行。参数供测试用。
bool qrdReleasesKeyAfterLogin({bool? desktop, bool? android}) =>
    (desktop ?? isDesktop) || (android ?? isAndroid);
