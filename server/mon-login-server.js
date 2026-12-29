   
                                         
  
                             
                        
  
        
                                      
                                      
                                        
                                          
                               
                                     
                                      
                                       
                                      
                                                      
                                          
                              
                                  
                                              
                                                          
  
                                      
                      
  
                                                  
                                    
                                      
                                    
  
                                    
                                  
                                           
                                          
                               
                                     
                                   
                                    
   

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
                                                       
var LEGACY_CUTOFF_MS = Date.UTC(2026, 11, 29, 2, 30, 0);
                                            
var LEGACY_UNTIL_MS = Date.UTC(2027, 2, 31, 15, 0, 0);
var LEGACY_MAX_CANDIDATES = 20;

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
    if (action === 'legacy-salts') return reply(handleLegacySalts(req));
    if (action === 'legacy-login') return reply(handleLegacyLogin(req));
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

                            
                                
                                  
                            
                               
                                
                                  
                               
                                 
                                  
                        
                                         
                     
function legacyRateLimited(id) {
  var cache = CacheService.getScriptCache();
  var key = 'legacy_' + hmacHex('legacy|' + id).slice(0, 40);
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
                     
  var globalKey = 'legacy_all_' +
    Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyyMMdd');
  var total = Number(cache.get(globalKey) || 0);
  if (total >= 100) return true;
  try { cache.put(globalKey, String(total + 1), 21600); } catch (e) {                }
  return false;
}

function legacyRef(fileId) {
  return hmacHex('legacy-file|' + fileId).slice(0, 40);
}

                                
function legacyCandidates(id) {
  var folderId = getFolderId();
  var currentName = fileNameFor(id);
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
      if (!(created < LEGACY_CUTOFF_MS)) continue;
      if (++scanned > 200) break;
      var old;
      try {
        old = JSON.parse(downloadAccountText(file.id));
      } catch (e) { continue; }
      if (!old || !validName(old.name)) continue;
      if (!validB64(old.salt, 16, 64)) continue;
      if (!old.save || !validB64(old.save.ciphertext, 16, MAX_CIPHERTEXT_LEN) ||
          !validB64(old.save.iv, 12, 32) ||
          typeof old.save.ts !== 'number') continue;
      candidates.push({ file: file, old: old });
      if (candidates.length >= LEGACY_MAX_CANDIDATES) break;
    }
    if (candidates.length >= LEGACY_MAX_CANDIDATES || scanned > 200) break;
    pageToken = result && result.nextPageToken ? result.nextPageToken : null;
    if (!pageToken) break;
  }
  return candidates;
}

function handleLegacySalts(req) {
  if (!validId(req.id)) return { ok: false, error: 'invalid-id' };
  if (Date.now() >= LEGACY_UNTIL_MS) {
    return { ok: false, error: 'invalid-credentials' };
  }
  return withLock(function () {
    if (legacyRateLimited(req.id)) return { ok: false, error: 'too-many' };
    var candidates = legacyCandidates(req.id);
    if (!candidates.length) {
      return { ok: true, candidates: [], trial: null };
    }
                                      
    var trial = Utilities.getUuid();
    try {
      CacheService.getScriptCache().put(
        'legacy_trial_' + hmacHex('trial|' + trial).slice(0, 40),
        JSON.stringify({ id: req.id, left: candidates.length }), 600);
    } catch (e) {                          }
    return {
      ok: true,
      trial: trial,
      candidates: candidates.map(function (c) {
        return { ref: legacyRef(c.file.id), salt: c.old.salt };
      })
    };
  });
}

function handleLegacyLogin(req) {
  if (!validId(req.id) || !validB64(req.verifier, 32, 64) ||
      !validB64(req.encKey, 40, 48) ||
      typeof req.ref !== 'string' || typeof req.trial !== 'string') {
    return { ok: false, error: 'invalid-credentials' };
  }
  if (Date.now() >= LEGACY_UNTIL_MS) {
    return { ok: false, error: 'invalid-credentials' };
  }
  return withLock(function () {
    var cache = CacheService.getScriptCache();
    var trialKey = 'legacy_trial_' +
      hmacHex('trial|' + req.trial).slice(0, 40);
    var trialState = null;
    try {
      var raw = cache.get(trialKey);
      if (raw) trialState = JSON.parse(raw);
    } catch (e) { trialState = null; }
    if (!trialState || trialState.id !== req.id ||
        !(trialState.left > 0)) {
      return { ok: false, error: 'invalid-credentials' };
    }
    trialState.left -= 1;
    try {
      if (trialState.left > 0) {
        cache.put(trialKey, JSON.stringify(trialState), 600);
      } else {
        cache.remove(trialKey);
      }
    } catch (e) {                }

    var candidates = legacyCandidates(req.id);
    var found = null;
    for (var i = 0; i < candidates.length; i++) {
      if (constantTimeEqual(legacyRef(candidates[i].file.id), req.ref)) {
        found = candidates[i];
        break;
      }
    }
    if (!found) return { ok: false, error: 'invalid-credentials' };

                                 
    var current = readAccount(req.id);
    if (current && current.save) {
      return { ok: false, error: 'invalid-credentials' };
    }

    var key = b64Bytes(req.encKey);
    var iv = b64Bytes(found.old.save.iv);
    var ct = b64Bytes(found.old.save.ciphertext);
    var aad = [];
    for (var j = 0; j < req.id.length; j++) aad.push(req.id.charCodeAt(j));
    if (key.length !== 32 || iv.length !== 12 ||
        !gcmTagValid(key, iv, aad, ct)) {
      return { ok: false, error: 'invalid-credentials' };
    }

    var account = {
      v: 1,
      name: found.old.name.trim(),
      salt: found.old.salt,
      verifierHash: verifierHash(found.old.salt, req.verifier),
      tokenHash: null,
      tokenExp: 0,
      save: {
        ciphertext: found.old.save.ciphertext,
        iv: found.old.save.iv,
        ts: found.old.save.ts
      }
    };
    var issued = issueToken(account);
    writeAccount(req.id, account);
                                         
    try {
      Drive.Files.update({ trashed: true }, found.file.id, null,
        { fields: 'id' });
    } catch (e) {                       }
    clearFails(req.id);
    cacheSalt(req.id, account.salt, 21600);
    return {
      ok: true, token: issued.token, exp: issued.exp,
      name: account.name, save: account.save
    };
  });
}

                              
                                         
                 
function b64Bytes(s) {
  return Utilities.base64Decode(s).map(function (b) {
    return b < 0 ? b + 256 : b;
  });
}

function gfMul8(a, b) {
  var p = 0;
  while (b) {
    if (b & 1) p ^= a;
    var hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

var aesSboxCache = null;
function aesSbox() {
  if (aesSboxCache) return aesSboxCache;
  var box = [0x63];
  for (var i = 1; i < 256; i++) {
    var inv = 1;
    for (var j = 1; j < 256; j++) {
      if (gfMul8(i, j) === 1) { inv = j; break; }
    }
    var s = inv;
    for (var r = 1; r <= 4; r++) {
      s ^= ((inv << r) | (inv >> (8 - r))) & 0xff;
    }
    box[i] = (s ^ 0x63) & 0xff;
  }
  aesSboxCache = box;
  return box;
}

function aesEncryptBlock(key, block) {
  var box = aesSbox();
  var w = key.slice();
  var rcon = 1;
  while (w.length < 240) {
    var temp = w.slice(w.length - 4);
    if (w.length % 32 === 0) {
      temp = [box[temp[1]] ^ rcon, box[temp[2]], box[temp[3]], box[temp[0]]];
      rcon = gfMul8(rcon, 2);
    } else if (w.length % 32 === 16) {
      temp = temp.map(function (b) { return box[b]; });
    }
    for (var i = 0; i < 4; i++) {
      w.push(w[w.length - 32] ^ temp[i]);
    }
  }
  var s = block.slice();
  function addRound(round) {
    for (var i = 0; i < 16; i++) s[i] ^= w[round * 16 + i];
  }
  function subShift() {
    var t = s.map(function (b) { return box[b]; });
    for (var r = 0; r < 4; r++) {
      for (var c = 0; c < 4; c++) {
        s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
      }
    }
  }
  addRound(0);
  for (var round = 1; round < 14; round++) {
    subShift();
    for (var c = 0; c < 4; c++) {
      var a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
      s[4 * c]     = gfMul8(a0, 2) ^ gfMul8(a1, 3) ^ a2 ^ a3;
      s[4 * c + 1] = a0 ^ gfMul8(a1, 2) ^ gfMul8(a2, 3) ^ a3;
      s[4 * c + 2] = a0 ^ a1 ^ gfMul8(a2, 2) ^ gfMul8(a3, 3);
      s[4 * c + 3] = gfMul8(a0, 3) ^ a1 ^ a2 ^ gfMul8(a3, 2);
    }
    addRound(round);
  }
  subShift();
  addRound(14);
  return s;
}

function ghashMul(x, y) {
  var z = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
  var v = y.slice();
  for (var i = 0; i < 128; i++) {
    if ((x[i >> 3] >> (7 - (i & 7))) & 1) {
      for (var j = 0; j < 16; j++) z[j] ^= v[j];
    }
    var lsb = v[15] & 1;
    for (var k = 15; k > 0; k--) {
      v[k] = (v[k] >> 1) | ((v[k - 1] & 1) << 7);
    }
    v[0] >>= 1;
    if (lsb) v[0] ^= 0xe1;
  }
  return z;
}

function gcmTagValid(key, iv, aad, ctWithTag) {
  if (ctWithTag.length < 16) return false;
  var ct = ctWithTag.slice(0, ctWithTag.length - 16);
  var tag = ctWithTag.slice(ctWithTag.length - 16);
  var h = aesEncryptBlock(key, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]);
  var y = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
  function absorb(data) {
    for (var off = 0; off < data.length; off += 16) {
      for (var i = 0; i < 16 && off + i < data.length; i++) {
        y[i] ^= data[off + i];
      }
      y = ghashMul(y, h);
    }
  }
  absorb(aad);
  absorb(ct);
  var lenBlock = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
  var aadBits = aad.length * 8;
  var ctBits = ct.length * 8;
  for (var i = 7; i >= 0; i--) {
    lenBlock[i] = aadBits & 0xff; aadBits = Math.floor(aadBits / 256);
    lenBlock[8 + i] = ctBits & 0xff; ctBits = Math.floor(ctBits / 256);
  }
  for (var j = 0; j < 16; j++) y[j] ^= lenBlock[j];
  y = ghashMul(y, h);
  var mask = aesEncryptBlock(key, iv.concat([0, 0, 0, 1]));
  var diff = 0;
  for (var k = 0; k < 16; k++) diff |= (y[k] ^ mask[k]) ^ tag[k];
  return diff === 0;
}
