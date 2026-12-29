   
                                         
  
                             
                        
  
        
                                      
                                      
                                        
                                          
                               
                                     
                                      
                                       
                                      
                                                      
                                          
                              
                                  
                                              
                                                          
  
                                      
                      
  
                                                  
                                    
                                      
                                    
  
                                         
                                              
                                         
                  
   

var FOLDER_NAME = 'mon-games-saves';
var TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;                
var MAX_CREATES_PER_DAY = 50;                          
var LOCK_RETRY_MS = 60 * 1000;                      
var MAX_FAILS = 5;
var FAIL_WINDOW_SEC = 900;       
var MAX_CIPHERTEXT_LEN = 65536;             
var ID_RE = /^[a-z0-9_-]{3,20}$/;
var B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
var SECRET_BACKUP_NAME = 'mon-secret-backup.json';
                                                    
var RECOVER_CUTOFF_MS = Date.UTC(2026, 11, 29, 2, 30, 0);
                                         
var RECOVER_UNTIL_MS = Date.UTC(2027, 2, 31, 15, 0, 0);
var RECOVER_MAX_CANDIDATES = 20;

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
    if (action === 'recover') return reply(handleRecover(req));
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

var cachedSecret = null;
var secretBackupChecked = false;

function secret() {
  if (cachedSecret) return cachedSecret;
  var props = PropertiesService.getScriptProperties();
  var s = props.getProperty('MON_SECRET');
  if (s && s.length >= 32) {
    cachedSecret = s;
    ensureSecretBackup(s);
    return s;
  }
  return withLock(function () {
    s = props.getProperty('MON_SECRET');
    if (s && s.length >= 32) {
      cachedSecret = s;
      ensureSecretBackup(s);
      return s;
    }
                                     
    var restored = readSecretBackup();
    if (restored) {
      props.setProperty('MON_SECRET', restored);
      cachedSecret = restored;
      secretBackupChecked = true;
      return restored;
    }
    var generated = sha256Hex(
      Utilities.getUuid() + '|' + Utilities.getUuid() + '|' +
      Utilities.getUuid() + '|' + Date.now());
    props.setProperty('MON_SECRET', generated);
    cachedSecret = generated;
    writeSecretBackup(generated);
    return generated;
  });
}

                                      
function ensureSecretBackup(s) {
  if (secretBackupChecked) return;
  secretBackupChecked = true;
  try {
    if (!findNamedFile(SECRET_BACKUP_NAME)) writeSecretBackup(s);
  } catch (e) {                     }
}

function readSecretBackup() {
  try {
    var file = findNamedFile(SECRET_BACKUP_NAME);
    if (!file) return null;
    var data = JSON.parse(downloadAccountText(file.id));
    if (data && typeof data.secret === 'string' && data.secret.length >= 32) {
      return data.secret;
    }
  } catch (e) {                       }
  return null;
}

function writeSecretBackup(s) {
  try {
    var folderId = getFolderId();
    var blob = Utilities.newBlob(
      JSON.stringify({ v: 1, secret: s }), 'text/plain', SECRET_BACKUP_NAME);
    var existing = findNamedFile(SECRET_BACKUP_NAME);
    if (existing) {
      Drive.Files.update(
        { name: SECRET_BACKUP_NAME, mimeType: 'text/plain' },
        existing.id, blob, { fields: 'id' });
    } else {
      Drive.Files.create({
        name: SECRET_BACKUP_NAME,
        mimeType: 'text/plain',
        parents: [folderId]
      }, blob, { fields: 'id' });
    }
    secretBackupChecked = true;
  } catch (e) {                     }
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

                                   
                              
function getFolderId() {
  if (cachedFolderId) return cachedFolderId;
  var props = PropertiesService.getScriptProperties();
  var folderId = props.getProperty('MON_FOLDER_ID');
  if (validStoredFolderId(folderId)) {
    cachedFolderId = folderId;
    return cachedFolderId;
  }
  return withLock(function () {
                                    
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

                                      
function fileNameFor(id) {
  return hmacHex('file|' + id) + '.json';
}

function escapeDriveQueryValue(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

                               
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

                                 
function findNamedFile(name) {
  var folderId = getFolderId();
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

                   
                             
                             
                           
                                   
function failKey(id) { return 'fail_' + hmacHex('fail|' + id).slice(0, 40); }

function getFailState(id) {
  var v = CacheService.getScriptCache().get(failKey(id));
  if (v === null) return { n: 0, last: 0 };
  try {
    var parsed = JSON.parse(v);
    if (parsed && typeof parsed.n === 'number') {
      return { n: parsed.n, last: Number(parsed.last) || 0 };
    }
  } catch (e) {                      }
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

                       
                           
                                        
function createCountKey() {
  return 'creates_' +
    Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyyMMdd');
}

function createLimitReached() {
  var count = Number(
    CacheService.getScriptCache().get(createCountKey()) || 0);
  return count >= MAX_CREATES_PER_DAY;
}

function recordCreate() {
  var cache = CacheService.getScriptCache();
  var key = createCountKey();
  var count = Number(cache.get(key) || 0) + 1;
  try { cache.put(key, String(count), 21600); } catch (e) {                }
                              
  try {
    var props = PropertiesService.getScriptProperties();
    props.deleteProperty(key);
    props.deleteProperty('creates_' + Utilities.formatDate(
      new Date(Date.now() - 24 * 60 * 60 * 1000), 'Asia/Tokyo', 'yyyyMMdd'));
  } catch (e) {                     }
}

                      
                                 
                                
                                  
function saltCacheKey(id) {
  return 'salt_' + hmacHex('saltcache|' + id).slice(0, 40);
}

function cacheSalt(id, salt, seconds) {
  try {
    CacheService.getScriptCache().put(saltCacheKey(id), salt, seconds);
  } catch (e) {                      }
}

                      

                                      
                       
function handleSalt(req) {
  if (!validId(req.id)) return { ok: false, error: 'invalid-id' };
  var cached = CacheService.getScriptCache().get(saltCacheKey(req.id));
  if (cached) return { ok: true, salt: cached };
  var account = readAccount(req.id);
  if (account && account.salt) {
    cacheSalt(req.id, account.salt, 21600);       
    return { ok: true, salt: account.salt };
  }
  var fake = Utilities.base64Encode(
    Utilities.computeHmacSha256Signature('salt|' + req.id, secret())
      .slice(0, 16));
  cacheSalt(req.id, fake, 300);        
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

                   
                                
                                
                                
                           
                                   
                                
                           
                                          
                          
                                 
function recoverRateLimited(id) {
  var cache = CacheService.getScriptCache();
  var key = 'recover_' + hmacHex('recover|' + id).slice(0, 40);
  var now = Date.now();
  var state = { n: 0, first: now };
  try {
    var raw = cache.get(key);
    if (raw) {
      var parsed = JSON.parse(raw);
      if (parsed && typeof parsed.n === 'number' &&
          now - Number(parsed.first || 0) < 60 * 60 * 1000) {
        state = { n: parsed.n, first: Number(parsed.first) };
      }
    }
  } catch (e) {                   }
  if (state.n >= 5) return true;
  state.n += 1;
  try { cache.put(key, JSON.stringify(state), 3600); } catch (e) {                }
                     
  var globalKey = 'recover_all_' +
    Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyyMMdd');
  var total = Number(cache.get(globalKey) || 0);
  if (total >= 100) return true;
  try { cache.put(globalKey, String(total + 1), 21600); } catch (e) {                }
  return false;
}

function handleRecover(req) {
  if (Date.now() >= RECOVER_UNTIL_MS) {
    return { ok: false, error: 'recover-closed' };
  }
  if (!validName(req.name)) return { ok: false, error: 'invalid-name' };
  var wantedName = req.name.trim();
  return withLock(function () {
    var account = checkToken(req);
    if (!account) return { ok: false, error: 'invalid-session' };
    if (recoverRateLimited(req.id)) return { ok: false, error: 'too-many' };
    var folderId = getFolderId();
    var currentName = fileNameFor(req.id);
    var query = "'" + escapeDriveQueryValue(folderId) + "' in parents" +
      " and mimeType = 'text/plain' and trashed = false";
    var candidates = [];
    var pageToken = null;
    var scanned = 0;
    for (var page = 0; page < 5; page++) {
      var options = {
        q: query,
        spaces: 'drive',
        pageSize: 100,
        fields: 'nextPageToken,files(id,name,mimeType,parents,createdTime)'
      };
      if (pageToken) options.pageToken = pageToken;
      var result = Drive.Files.list(options);
      var files = result && result.files ? result.files : [];
      for (var i = 0; i < files.length; i++) {
        var file = files[i];
        if (!file || !file.id || file.name === currentName ||
            file.name === SECRET_BACKUP_NAME) continue;
        if (!file.parents || file.parents.indexOf(folderId) === -1) continue;
        var created = Date.parse(file.createdTime || '');
        if (!(created < RECOVER_CUTOFF_MS)) continue;
        if (++scanned > 200) break;
        var old;
        try {
          old = JSON.parse(downloadAccountText(file.id));
        } catch (e) { continue; }
        if (!old || old.name !== wantedName) continue;
        if (!validB64(old.salt, 16, 64)) continue;
        if (!old.save || !validB64(old.save.ciphertext, 16, MAX_CIPHERTEXT_LEN) ||
            !validB64(old.save.iv, 12, 32) ||
            typeof old.save.ts !== 'number') continue;
        candidates.push({
          salt: old.salt,
          save: {
            ciphertext: old.save.ciphertext,
            iv: old.save.iv,
            ts: old.save.ts
          }
        });
        if (candidates.length >= RECOVER_MAX_CANDIDATES) break;
      }
      if (candidates.length >= RECOVER_MAX_CANDIDATES || scanned > 200) break;
      pageToken = result && result.nextPageToken ? result.nextPageToken : null;
      if (!pageToken) break;
    }
    return { ok: true, candidates: candidates };
  });
}
