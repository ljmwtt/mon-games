/* MON-GAMES login backend (remote-loaded by the GAS loader).
   Edit + re-sign with sign-server.mjs, then push. Do not edit the .sig by hand. */
/**
 * MON-GAMES セーブ受け付け (Google Apps Script)
 *
 * ID+パスワードのアカウントと、暗号化されたセーブを
 * 所有者のGoogleドライブへ保存します。
 *
 * 安全設計:
 * - 生パスワードは受け取りません。クライアントがPBKDF2で導出した
 *   照合値だけを受け取り、秘密値(MON_SECRET)と組み合わせて
 *   さらにハッシュ化して保存します(保存値をそのまま送っても通りません)。
 * - セーブはクライアント側でAES-GCM暗号化済みの暗号文だけを保存します。
 * - 取得・保存・ログアウトはセッショントークン必須です。
 * - IDごとの失敗回数を数え、5回失敗後は60秒に1回だけ照合します
 *   (当てずっぽうは1分に1回まで。本人は最大60秒待てば入れます)。
 * - アカウント作成は1日50件までです(荒らしで枠を埋められないため)。
 * - アカウント一覧を返す口はありません。ファイル名にIDは使いません。
 * - Drive権限は drive.file のみです。Advanced Drive Serviceで、
 *   このスクリプト自身が作成した mon-games-saves フォルダと、
 *   その中へ作成したアカウントファイルだけを扱います。
 *   既存の同名フォルダや、他のフォルダは名前検索で拾いません。
 * - ファイル内容の取得だけは、Drive APIの固定URLへUrlFetchAppで
 *   alt=media を付けます(Advanced Drive Serviceでは本文を取得できないため)。
 *
 * 秘密値は初回アクセス時に自動生成してスクリプトプロパティへ保存します。
 * 利用者が値を入力する必要はありません。
 */

var FOLDER_NAME = 'mon-games-saves';
var TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30日(使うたびに延長)
var MAX_CREATES_PER_DAY = 50; // 荒らし対策: アカウント作成は1日50件まで
var LOCK_RETRY_MS = 60 * 1000; // 失敗5回後は60秒に1回だけ照合する
var MAX_FAILS = 5;
var FAIL_WINDOW_SEC = 900; // 15分
var MAX_CIPHERTEXT_LEN = 65536; // base64文字数
var ID_RE = /^[a-z0-9_-]{3,20}$/;
var B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function handleRequest(e) {
  try {
    var req = JSON.parse(e.postData.contents);
    var action = req.action;
    if (action === 'salt') return reply(handleSalt(req));
    if (action === 'create') return reply(handleCreate(req));
    if (action === 'login') return reply(handleLogin(req));
    if (action === 'fetch') return reply(handleFetch(req));
    if (action === 'save') return reply(handleSave(req));
    if (action === 'logout') return reply(handleLogout(req));
    return reply({ ok: false, error: 'unknown-action' });
  } catch (err) {
    return reply({ ok: false, error: 'server' });
  }
}

function reply(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

function secret() {
  var props = PropertiesService.getScriptProperties();
  var s = props.getProperty('MON_SECRET');
  if (s && s.length >= 32) return s;
  return withLock(function () {
    s = props.getProperty('MON_SECRET');
    if (s && s.length >= 32) return s;
    var generated = sha256Hex(
      Utilities.getUuid() + '|' + Utilities.getUuid() + '|' +
      Utilities.getUuid() + '|' + Date.now());
    props.setProperty('MON_SECRET', generated);
    return generated;
  });
}

function hex(bytes) {
  return bytes.map(function (b) {
    var v = (b < 0 ? b + 256 : b).toString(16);
    return v.length === 1 ? '0' + v : v;
  }).join('');
}

function hmacHex(message) {
  return hex(Utilities.computeHmacSha256Signature(message, secret()));
}

function sha256Hex(message) {
  return hex(Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256, message, Utilities.Charset.UTF_8));
}

/* 保存する照合値: 秘密値とソルトを混ぜてハッシュ化する。
   ドライブの中身が漏れても、この値を送るだけではログインできません。 */
function verifierHash(saltB64, verifierB64) {
  return sha256Hex(secret() + '|' + saltB64 + '|' + verifierB64);
}

function tokenHash(token) {
  return sha256Hex(secret() + '|token|' + token);
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  var diff = a.length ^ b.length;
  var len = Math.max(a.length, b.length);
  for (var i = 0; i < len; i++) {
    diff |= (a.charCodeAt(i % a.length) || 0) ^ (b.charCodeAt(i % b.length) || 0);
  }
  return diff === 0;
}

function validId(id) {
  return typeof id === 'string' && ID_RE.test(id);
}

function validName(name) {
  if (typeof name !== 'string') return false;
  var trimmed = name.trim();
  var len = Array.from(trimmed).length;
  return len >= 1 && len <= 10 && !/[\u0000-\u001f\u007f]/.test(trimmed);
}

function validB64(s, minLen, maxLen) {
  return typeof s === 'string' && s.length >= minLen &&
    s.length <= maxLen && B64_RE.test(s);
}

var cachedFolderId = null;
var lockDepth = 0;

function withLock(fn) {
  if (lockDepth > 0) return fn();
  var lock = LockService.getScriptLock();
  lock.waitLock(10000);
  lockDepth++;
  try {
    return fn();
  } finally {
    lockDepth--;
    lock.releaseLock();
  }
}

function isNotFoundError(err) {
  var message = String(err && err.message ? err.message : err);
  return /not found|404/i.test(message);
}

/* 保存済みIDが、このスクリプトから見えるフォルダを指すか確認する。
   drive.file では、スクリプトが作成していない既存フォルダは見えません。 */
function validStoredFolderId(folderId) {
  if (!folderId || !/^[A-Za-z0-9_-]+$/.test(folderId)) return false;
  try {
    var folder = Drive.Files.get(folderId, {
      fields: 'id,mimeType,trashed'
    });
    return folder && folder.id === folderId && !folder.trashed &&
      folder.mimeType === 'application/vnd.google-apps.folder';
  } catch (e) {
    if (isNotFoundError(e)) return false;
    throw e;
  }
}

/* フォルダは必ずこのスクリプトが作成し、そのIDだけを保持します。
   同名フォルダが既にあっても検索・再利用しません。 */
function getFolderId() {
  if (cachedFolderId) return cachedFolderId;
  var props = PropertiesService.getScriptProperties();
  var folderId = props.getProperty('MON_FOLDER_ID');
  if (validStoredFolderId(folderId)) {
    cachedFolderId = folderId;
    return cachedFolderId;
  }
  return withLock(function () {
    /* 待っている間に別実行が作成した場合は、そのIDを使う */
    folderId = props.getProperty('MON_FOLDER_ID');
    if (validStoredFolderId(folderId)) {
      cachedFolderId = folderId;
      return cachedFolderId;
    }
    var folder = Drive.Files.create({
      name: FOLDER_NAME,
      mimeType: 'application/vnd.google-apps.folder'
    });
    if (!folder || !folder.id) throw new Error('folder create failed');
    props.setProperty('MON_FOLDER_ID', folder.id);
    cachedFolderId = folder.id;
    return cachedFolderId;
  });
}

/* ファイル名はIDから秘密値で作るため、名前からIDは分かりません */
function fileNameFor(id) {
  return hmacHex('file|' + id) + '.json';
}

function escapeDriveQueryValue(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

/* 検索は必ず作成済みフォルダの直下だけに限定します。 */
function findAccountFile(id) {
  var folderId = getFolderId();
  var name = fileNameFor(id);
  var query = "'" + escapeDriveQueryValue(folderId) + "' in parents" +
    " and name = '" + escapeDriveQueryValue(name) + "'" +
    " and mimeType = 'text/plain' and trashed = false";
  var result = Drive.Files.list({
    q: query,
    spaces: 'drive',
    pageSize: 2,
    fields: 'files(id,name,mimeType,parents)'
  });
  var files = result && result.files ? result.files : [];
  for (var i = 0; i < files.length; i++) {
    var file = files[i];
    if (file && file.id && file.name === name &&
        file.parents && file.parents.indexOf(folderId) !== -1) {
      return file;
    }
  }
  return null;
}

function downloadAccountText(fileId) {
  if (!/^[A-Za-z0-9_-]+$/.test(fileId)) throw new Error('invalid file id');
  var response = UrlFetchApp.fetch(
    'https://www.googleapis.com/drive/v3/files/' +
      encodeURIComponent(fileId) + '?alt=media', {
      method: 'get',
      headers: { Authorization: 'Bearer ' + ScriptApp.getOAuthToken() },
      muteHttpExceptions: true
    });
  if (response.getResponseCode() !== 200) {
    throw new Error('account download failed: ' + response.getResponseCode());
  }
  return response.getContentText('UTF-8');
}

function readAccount(id) {
  var file = findAccountFile(id);
  if (!file) return null;
  /* 壊れたファイルや取得失敗を「アカウントなし」と誤判定しない */
  return JSON.parse(downloadAccountText(file.id));
}

function writeAccount(id, account) {
  var folderId = getFolderId();
  var name = fileNameFor(id);
  var content = JSON.stringify(account);
  var blob = Utilities.newBlob(content, 'text/plain', name);
  var existing = findAccountFile(id);
  if (existing) {
    Drive.Files.update({
      name: name,
      mimeType: 'text/plain'
    }, existing.id, blob, { fields: 'id' });
  } else {
    Drive.Files.create({
      name: name,
      mimeType: 'text/plain',
      parents: [folderId]
    }, blob, { fields: 'id' });
  }
}

/* ---- 失敗回数制限 ----
   5回失敗したら、照合は60秒に1回だけ受け付けます。
   早すぎる試行は照合せずに断り、待ち時間は延ばしません
   (連打しても本人の待ちは最大60秒のままです)。
   正しいパスワードなら、60秒たった試行でそのまま入れます。 */
function failKey(id) { return 'fail_' + hmacHex('fail|' + id).slice(0, 40); }

function getFailState(id) {
  var v = CacheService.getScriptCache().get(failKey(id));
  if (v === null) return { n: 0, last: 0 };
  try {
    var parsed = JSON.parse(v);
    if (parsed && typeof parsed.n === 'number') {
      return { n: parsed.n, last: Number(parsed.last) || 0 };
    }
  } catch (e) { /* 旧形式(数字だけ)は下で読む */ }
  return { n: Number(v) || 0, last: 0 };
}

function recordFail(id) {
  var state = getFailState(id);
  state.n += 1;
  state.last = Date.now();
  CacheService.getScriptCache().put(
    failKey(id), JSON.stringify(state), FAIL_WINDOW_SEC);
}

function clearFails(id) {
  CacheService.getScriptCache().remove(failKey(id));
}

/* ---- アカウント作成の1日上限 ---- */
function createCountKey() {
  return 'creates_' +
    Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyyMMdd');
}

function createLimitReached() {
  var count = Number(
    PropertiesService.getScriptProperties().getProperty(createCountKey()) || 0);
  return count >= MAX_CREATES_PER_DAY;
}

function recordCreate() {
  var props = PropertiesService.getScriptProperties();
  var key = createCountKey();
  var count = Number(props.getProperty(key) || 0) + 1;
  props.setProperty(key, String(count));
  /* 昨日の分は消しておく(たまらないように) */
  var yesterday = 'creates_' + Utilities.formatDate(
    new Date(Date.now() - 24 * 60 * 60 * 1000), 'Asia/Tokyo', 'yyyyMMdd');
  if (yesterday !== key) props.deleteProperty(yesterday);
}

/* ---- ソルトのキャッシュ ----
   ソルトは変わらないので覚えておき、連打でDrive読み取りと
   実行枠を削られないようにします。存在しないIDの偽ソルトも
   短時間だけ覚えます(作成されたら本物で上書きされます)。 */
function saltCacheKey(id) {
  return 'salt_' + hmacHex('saltcache|' + id).slice(0, 40);
}

function cacheSalt(id, salt, seconds) {
  try {
    CacheService.getScriptCache().put(saltCacheKey(id), salt, seconds);
  } catch (e) { /* キャッシュ失敗は無視してよい */ }
}

/* ---- 各アクション ---- */

/* ソルトを返す。存在しないIDには、秘密値から作った偽ソルトを返すため、
   応答からIDの有無は分かりません。 */
function handleSalt(req) {
  if (!validId(req.id)) return { ok: false, error: 'invalid-id' };
  var cached = CacheService.getScriptCache().get(saltCacheKey(req.id));
  if (cached) return { ok: true, salt: cached };
  var account = readAccount(req.id);
  if (account && account.salt) {
    cacheSalt(req.id, account.salt, 21600); // 6時間
    return { ok: true, salt: account.salt };
  }
  var fake = Utilities.base64Encode(
    Utilities.computeHmacSha256Signature('salt|' + req.id, secret())
      .slice(0, 16));
  cacheSalt(req.id, fake, 300); // 5分だけ
  return { ok: true, salt: fake };
}

function issueToken(account) {
  var token = sha256Hex(
    Utilities.getUuid() + '|' + Utilities.getUuid() + '|' + secret());
  account.tokenHash = tokenHash(token);
  account.tokenExp = Date.now() + TOKEN_TTL_MS;
  return { token: token, exp: account.tokenExp };
}

function handleCreate(req) {
  if (!validId(req.id)) return { ok: false, error: 'invalid-id' };
  if (!validName(req.name)) return { ok: false, error: 'invalid-name' };
  if (!validB64(req.salt, 16, 64) || !validB64(req.verifier, 32, 64)) {
    return { ok: false, error: 'invalid-credentials' };
  }
  return withLock(function () {
    if (readAccount(req.id)) return { ok: false, error: 'id-taken' };
    if (createLimitReached()) return { ok: false, error: 'create-limit' };
    var account = {
      v: 1,
      name: req.name.trim(),
      salt: req.salt,
      verifierHash: verifierHash(req.salt, req.verifier),
      tokenHash: null,
      tokenExp: 0,
      save: null
    };
    var issued = issueToken(account);
    writeAccount(req.id, account);
    recordCreate();
    cacheSalt(req.id, account.salt, 21600);
    clearFails(req.id);
    return { ok: true, token: issued.token, exp: issued.exp, name: account.name, save: null };
  });
}

function handleLogin(req) {
  if (!validId(req.id) || !validB64(req.verifier, 32, 64)) {
    return { ok: false, error: 'invalid-credentials' };
  }
  return withLock(function () {
    /* 5回失敗後は60秒に1回だけ照合する。早すぎる試行は照合せず
       断り、最後の照合時刻も更新しない(連打で待ちは延びない)。 */
    var state = getFailState(req.id);
    if (state.n >= MAX_FAILS && Date.now() - state.last < LOCK_RETRY_MS) {
      return { ok: false, error: 'too-many' };
    }
    var account = readAccount(req.id);
    var expected = account
      ? account.verifierHash
      : verifierHash('AAAAAAAAAAAAAAAAAAAAAA==', req.verifier);
    var actual = account
      ? verifierHash(account.salt, req.verifier)
      : verifierHash('AAAAAAAAAAAAAAAAAAAAAA==', 'invalid');
    if (!account || !constantTimeEqual(actual, expected)) {
      recordFail(req.id);
      return { ok: false, error: 'invalid-credentials' };
    }
    clearFails(req.id);
    var issued = issueToken(account);
    writeAccount(req.id, account);
    return {
      ok: true, token: issued.token, exp: issued.exp,
      name: account.name || '',
      save: account.save || null
    };
  });
}

function checkToken(req) {
  if (!validId(req.id) || typeof req.token !== 'string' ||
      req.token.length < 32 || req.token.length > 128) return null;
  var account = readAccount(req.id);
  if (!account || !account.tokenHash) return null;
  if (!account.tokenExp || account.tokenExp < Date.now()) return null;
  if (!constantTimeEqual(tokenHash(req.token), account.tokenHash)) return null;
  return account;
}

/* ログイン状態は使うたびに30日へ延ばす(旧90日の分も30日に寄せる)。
   書き換えが要る場合だけ true を返す。 */
function touchToken(account) {
  var target = Date.now() + TOKEN_TTL_MS;
  if (account.tokenExp > target ||
      account.tokenExp < target - 24 * 60 * 60 * 1000) {
    account.tokenExp = target;
    return true;
  }
  return false;
}

function handleFetch(req) {
  return withLock(function () {
    var account = checkToken(req);
    if (!account) return { ok: false, error: 'invalid-session' };
    if (touchToken(account)) writeAccount(req.id, account);
    return {
      ok: true, name: account.name || '', save: account.save || null,
      exp: account.tokenExp
    };
  });
}

function handleSave(req) {
  var save = req.save;
  if (!save || !validB64(save.ciphertext, 16, MAX_CIPHERTEXT_LEN) ||
      !validB64(save.iv, 12, 32) ||
      typeof save.ts !== 'number' || !(save.ts >= 0) ||
      save.ts > Date.now() + 5 * 60 * 1000) {
    return { ok: false, error: 'invalid-save' };
  }
  return withLock(function () {
    var account = checkToken(req);
    if (!account) return { ok: false, error: 'invalid-session' };
    /* 古いセーブでの上書き(巻き戻し)を防ぐ */
    if (account.save && typeof account.save.ts === 'number' &&
        save.ts < account.save.ts) {
      return { ok: true, save: account.save };
    }
    account.save = {
      ciphertext: save.ciphertext,
      iv: save.iv,
      ts: save.ts
    };
    touchToken(account);
    writeAccount(req.id, account);
    return { ok: true, exp: account.tokenExp };
  });
}

function handleLogout(req) {
  return withLock(function () {
    var account = checkToken(req);
    if (!account) return { ok: false, error: 'invalid-session' };
    account.tokenHash = null;
    account.tokenExp = 0;
    writeAccount(req.id, account);
    return { ok: true };
  });
}
