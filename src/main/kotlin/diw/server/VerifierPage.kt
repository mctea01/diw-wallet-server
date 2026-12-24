package diw.server

/**
 * The verifier's web page (docs/DESIGN.md 3.6): pick a credential, then let the holder present it by QR code, by a
 * link that opens this wallet or the card's official client on the same device, or through the browser's Digital
 * Credentials API; then the verdict, check by check. No external resources.
 */
object VerifierPage {
    private const val STYLE = """
:root{--bg:#f6f7f9;--fg:#1b1f24;--muted:#5b6472;--card:#fff;--line:#d8dde3;--accent:#3f51b5;--on-accent:#fff;--ok:#1b7a3d;--bad:#b3261e;--warn:#9a5b00}
@media (prefers-color-scheme:dark){:root{--bg:#121417;--fg:#e6e8eb;--muted:#9aa3ad;--card:#1c1f24;--line:#30353c;--accent:#8c9eff;--on-accent:#10132b;--ok:#5fd38a;--bad:#ff8a80;--warn:#ffb74d}}
*{box-sizing:border-box}a{color:var(--accent)}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,"Noto Sans TC","PingFang TC","Microsoft JhengHei",sans-serif}
main{max-width:720px;margin:0 auto;padding:24px 16px 48px}h1{font-size:1.4rem;margin:0 0 4px}h2{font-size:1.1rem;margin:0 0 8px}h3{font-size:1rem;margin:16px 0 6px}p.sub{color:var(--muted);margin:0 0 20px}
section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
label{display:block;font-weight:600;margin:12px 0 4px}label.inline{display:flex;gap:8px;align-items:center;font-weight:400;margin:6px 0}
input[type=text],input[type=password],select,textarea{width:100%;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit}
textarea{font:13px/1.4 ui-monospace,Consolas,monospace;min-height:160px}
.hint{color:var(--muted);font-size:.875rem;margin:4px 0 0}
button,a.button{display:inline-block;margin:12px 8px 0 0;padding:10px 18px;border:0;border-radius:8px;background:var(--accent);color:var(--on-accent);font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
button.secondary,a.secondary{background:transparent;color:var(--accent);border:1px solid var(--accent)}button:disabled{opacity:.5;cursor:not-allowed}
.qr{display:block;width:min(320px,100%);margin:12px auto;border-radius:8px}.center{text-align:center}
.tabs{display:flex;flex-wrap:wrap;gap:8px;justify-content:center}.tabs button{margin:0;padding:6px 12px;font-size:.875rem}
.links a.button{display:block;margin:8px 0 0}.links .hint{margin:2px 0 0 4px}
.verdict{border-radius:10px;padding:12px 14px;margin-bottom:12px;font-weight:600}
.verdict.ok{background:color-mix(in srgb,var(--ok) 14%,transparent);color:var(--ok)}.verdict.bad{background:color-mix(in srgb,var(--bad) 14%,transparent);color:var(--bad)}
.cred{border:1px solid var(--line);border-radius:10px;padding:12px;margin:12px 0}
.tag{display:inline-block;border-radius:6px;padding:0 8px;margin:2px 4px 2px 0;font-size:.8rem;border:1px solid var(--line)}
.PASS{color:var(--ok)}.FAIL{color:var(--bad)}.WARN,.UNKNOWN{color:var(--warn)}
table{width:100%;border-collapse:collapse}td{padding:6px 4px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-all}td:first-child{color:var(--muted);width:38%}
.pick label.inline{align-items:baseline;flex-wrap:wrap}.pick code{font:12px/1.4 ui-monospace,Consolas,monospace;color:var(--muted)}.pick .group{color:var(--muted);font-size:.875rem;margin:12px 0 2px;font-weight:600}
ul{padding-left:20px;margin:8px 0}.error{color:var(--bad);margin-top:12px}[hidden]{display:none!important}
"""

    fun html(needsCode: Boolean, standard: StandardVerifier?): String = """<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>網頁查驗</title><style>$STYLE</style></head><body><main>
<h1>網頁查驗</h1>
<p class="sub">選擇要查驗的證件，持卡人可以掃描 QR Code、在同一台裝置直接開啟本錢包或證件的官方 App，或透過瀏覽器的數位憑證 API 出示。出示的內容只保存在伺服器記憶體中數分鐘，供這個頁面讀取，不寫入紀錄。</p>
<section id="ask">
  <h2>1. 要查驗的證件</h2>
  <select id="preset" aria-label="證件"></select>
  <p class="hint" id="presetDetail"></p>
  <div id="twdiwFields" hidden>
    <label for="cardType">卡片類型代碼</label>
    <input type="text" id="cardType" maxlength="80" placeholder="例如 00000000_example_card">
    <p class="hint">卡片的類型名稱（VC 的 type），可向發卡機關或在發卡端的中繼資料查得。</p>
    <label for="cardName">卡片名稱（選填）</label>
    <input type="text" id="cardName" maxlength="60" placeholder="顯示在持卡人的同意畫面">
  </div>
  <div id="fieldsBox" hidden>
    <label for="fields">要揭露的欄位</label>
    <input type="text" id="fields" placeholder="以逗號分隔，例如 name, birthdate">
    <p class="hint">只會顯示這些欄位；皮夾多送的欄位會被捨棄。欄位名稱是卡片的英文欄位代碼，持卡人可在本錢包的卡片內容按「顯示詳細資訊」看到。</p>
  </div>
  <div id="typeBox" hidden>
    <label for="w3cType">W3C 憑證類型（type，選填）</label>
    <input type="text" id="w3cType" maxlength="200" placeholder="例如 VerifiedEmployee">
    <label for="w3cClaims">要揭露的欄位（選填）</label>
    <input type="text" id="w3cClaims" placeholder="credentialSubject 下的欄位，以逗號分隔">
  </div>
  <div id="zkpBox" hidden>
    <label>要揭露的欄位（證件類型與簽發國一律揭露）</label>
    <label class="inline"><input type="checkbox" name="zkpField" value="fullname">姓名</label>
    <label class="inline"><input type="checkbox" name="zkpField" value="nationality">國籍</label>
    <label class="inline"><input type="checkbox" name="zkpField" value="birthdate">出生日期</label>
    <label class="inline"><input type="checkbox" name="zkpField" value="expiry_date">效期</label>
    <label class="inline"><input type="checkbox" name="zkpField" value="document_number">證件號碼</label>
    <label class="inline"><input type="checkbox" name="zkpField" value="gender">性別</label>
    <label for="zkpAge">年滿幾歲（選填，只證明條件、不揭露出生日期）</label>
    <input type="text" id="zkpAge" inputmode="numeric" maxlength="3" placeholder="例如 18">
    <label for="zkpNationality">國籍屬於（選填）</label>
    <input type="text" id="zkpNationality" placeholder="ISO 3166-1 三碼，以逗號分隔，例如 TWN, JPN">
    <label for="zkpIssuing">簽發國屬於（選填）</label>
    <input type="text" id="zkpIssuing" placeholder="例如 TWN">
    <label class="inline"><input type="checkbox" id="zkpFace">人臉比對（zkPassport FaceMatch，與護照相片比對）</label>
    <label class="inline"><input type="checkbox" id="zkpStrict">嚴格活體檢查</label>
    <label class="inline"><input type="checkbox" id="zkpDev">接受 zkPassport 測試證件（開發模式，使用 Sepolia 登錄）</label>
    <p class="hint">證明在持有人的手機上產生，伺服器以原生程式庫驗證證明並對照 zkPassport 電路登錄與本伺服器的護照根憑證。</p>
  </div>
  <div id="pickBox" class="pick" hidden>
    <label>要揭露的欄位</label>
    <p class="hint">勾選要請持卡人出示的欄位。欄位清單來自本伺服器的錢包程式；灰色的是請求使用的欄位名稱，持卡人在錢包的證件內容按「顯示詳細資訊」也會看到同樣的名稱。</p>
    <div id="pickList"></div>
  </div>
  <div id="claimsBox" hidden>
    <label for="extraClaims">清單以外的欄位（選填）</label>
    <input type="text" id="extraClaims" placeholder="欄位名稱，以逗號分隔，例如 姓名">
    <p class="hint">文件的內容欄位多半以文件上印的標示命名，可向持卡人確認（錢包證件內容的「顯示詳細資訊」）。加上的欄位每一組都要有；持有人的憑證沒有這些欄位就無法回答。</p>
  </div>
  <div id="bondsBox" hidden>
    <div id="bondsParams"></div>
    <p class="hint">持有人的錢包從保存的 MyData 文件當場計算答案，只揭露是或否；憑證帶著這個問題與文件指紋，查驗方沒有原檔無法重算，屬於「持有人衍生」。</p>
  </div>
  <details id="dcqlBox" hidden>
    <summary>進階：檢視或編輯 DCQL</summary>
    <textarea id="dcql" spellcheck="false" aria-label="DCQL"></textarea>
    <p class="hint">OpenID4VP 1.0 第 6 節的 DCQL；可加入多張證件與 credential_sets。支援 mso_mdoc、dc+sd-jwt、jwt_vc_json、ldp_vc。</p>
  </details>
  <div id="policyBox" hidden>
    <h2 style="margin-top:20px">2. 查驗規則</h2>
    <label>接受的保證層級</label>
    <label class="inline"><input type="checkbox" name="accept" value="TRUSTED_ISSUER" checked>信任清單或信任根內的發行端（T1、T2）</label>
    <label class="inline"><input type="checkbox" name="accept" value="DOCUMENT_DERIVED" checked>機關簽章文件衍生：附 zkPDF 證明，或護照晶片被動驗證在本處重做通過</label>
    <label class="inline"><input type="checkbox" name="accept" value="HOLDER_DERIVED">持有人衍生或自簽（文件衍生、護照 Photo ID、彙整身分憑證、Bonds MyData 問答）</label>
    <label class="inline"><input type="checkbox" name="accept" value="OTHER_ISSUER">其他可驗證的發行端（T3）</label>
    <label class="inline"><input type="checkbox" name="accept" value="SANDBOX">測試環境的發行端</label>
    <label for="risk">用途風險（決定撤銷狀態要多嚴格）</label>
    <select id="risk"><option value="LOW">低：會員、折扣</option><option value="MEDIUM" selected>中：政府卡片、年齡</option><option value="HIGH">高：身分、金融、門禁</option></select>
    <label for="prefix">查驗端識別（client_id）</label>
    <select id="prefix"><option value="x509_san_dns">x509_san_dns（網域憑證）</option><option value="x509_hash">x509_hash（憑證雜湊）</option><option value="decentralized_identifier">decentralized_identifier（DID）</option></select>
    <label class="inline"><input type="checkbox" id="encrypt" checked>加密回應（direct_post.jwt）</label>
  </div>
  <label for="purpose">查驗目的</label>
  <input type="text" id="purpose" maxlength="100" value="身分查驗">
  <p class="hint">數位憑證皮夾的方言會把目的送給皮夾顯示；OpenID4VP 1.0 與 DCQL 沒有目的欄位，標準查驗只在本頁與結果中顯示。</p>
  ${if (needsCode) """<label for="code">存取碼</label><input type="password" id="code" autocomplete="off"><p class="hint">這台伺服器只供授權的查驗方使用。</p>""" else ""}
  <h2 style="margin-top:20px">3. 出示方式</h2>
  <button id="start">產生 QR Code 與開啟連結</button>
  <button id="dcapi" class="secondary">以瀏覽器數位憑證 API 出示</button>
  <p class="hint" id="dcapiHint"></p>
  <p class="error" id="askError" hidden></p>
</section>
<section id="wait" hidden>
  <h2>請持卡人出示</h2>
  <p class="hint center">以另一台手機的皮夾掃描：</p>
  <div class="tabs" id="qrTabs"></div>
  <img class="qr" id="qr" alt="出示用的 QR Code">
  <h3>在這台裝置開啟</h3>
  <div class="links" id="links"></div>
  <p class="center" id="progress" hidden></p>
  <p class="center hint" id="countdown"></p>
  <p class="center"><button class="secondary" id="cancel">取消</button></p>
</section>
<section id="dcwait" hidden>
  <h2>等待瀏覽器出示</h2>
  <p class="hint">瀏覽器會列出可出示的皮夾與證件；同時送出 OpenID4VP 1.0（簽章與未簽章）的請求，只要求 mdoc 證件時另送 ISO 18013-7 附錄 C，由皮夾選擇。</p>
  <p class="center"><button class="secondary" id="dcCancel">取消</button></p>
</section>
<section id="done" hidden>
  <div class="verdict" id="verdict"></div>
  <div id="detail"></div>
  <div id="zkBox" class="cred" hidden>
    <h3>在瀏覽器以 WASM 重新驗證（可選）</h3>
    <p class="hint">以 Barretenberg 官方的 WebAssembly 版本，在這台電腦重新檢查伺服器驗過的零知識證明，不必只相信伺服器。瀏覽器只重做密碼學檢查；證明的公開輸入是否對應這張證件與請求，由伺服器判斷（上方結果）。會下載約 4 MB 的程式與證明，不含揭露的欄位。</p>
    <button id="zkRun" class="secondary">開始驗證</button>
    <p id="zkSummary"></p>
    <table id="zkTable"></table>
    <p class="hint" id="zkReleases"></p>
  </div>
  <button id="again">再查驗一次</button>
</section>
<p class="hint"><a href="/verify/privacy">隱私說明</a>${standard?.let { "　查驗端憑證根 SHA-256：<code>${it.x509.rootSha256}</code>" } ?: ""}</p>
</main><script src="/verify/app.js"></script></body></html>"""

    const val SCRIPT = """(function(){
'use strict';
var $ = function(id){return document.getElementById(id);};
var presets = [], current = null, session = null, api = '', timer = null, qrLink = '', standard = false, dcAttempt = null, attempts = 0;
var zkWeb = false, zkReleases = [], last = null, zkWorkers = [], catalog = {};
var ZK_DIRS = {'bb-6.0.0':'bb6','bb-5.0.0':'bb5'};
var ZKP_STATES = {connecting:'正在連線 zkPassport 的轉送伺服器…',waiting:'',scanned:'持有人已掃描，等待讀取護照晶片…',generating:'持有人的手機正在產生證明…',receiving:'正在接收證明',verifying:'伺服器正在驗證證明…'};
var ZKP_FAIL = {rejected:'持有人拒絕了這次請求',expired:'請求已過期，請重新建立',cancelled:'已取消',connection:'無法連線 zkPassport 的轉送伺服器',unsupported_document:'持有人的證件不受支援',proof_failed:'持有人的手機無法產生證明',holder_error:'持有人的 App 回報錯誤',native_unavailable:'伺服器無法驗證證明（原生程式庫或電路未就緒）'};
var CHECKS = {'signature and holder binding':'簽章與持有者綁定','issuer trust':'發行端信任','validFrom':'生效時間','validUntil':'到期時間','status':'撤銷狀態','KB-JWT aud':'金鑰綁定對象','KB-JWT iat':'金鑰綁定時間','key binding':'金鑰綁定','type':'類型','vct':'類型（vct）','requested claims':'要求的欄位','pseudonym':'假名','state':'state 參數','vp_token ids':'回應的證件代號','requested credentials':'要求的證件'};
var STATUS = {PASS:'通過',FAIL:'未通過',WARN:'注意',UNKNOWN:'未知'};
var LEVELS = {TRUSTED_ISSUER:'信任清單發行端',DOCUMENT_DERIVED:'機關簽章文件衍生',HOLDER_DERIVED:'持有人衍生',OTHER_ISSUER:'其他發行端',SANDBOX:'測試環境'};
var VERDICT = {ACCEPT:'可接受',CAUTION:'需留意',REJECT:'拒絕'};
var FINDING = {VALID:'有效',VALID_TLS_ONLY:'有效（狀態清單只經 TLS 確認）',VALID_UNVERIFIED:'有效（狀態清單未驗章）',REVOKED:'已撤銷',SUSPENDED:'已停用',NO_STATUS:'沒有狀態參照',UNKNOWN:'無法取得',NOT_CHECKED:'未檢查'};
var hasDcApi = typeof window.DigitalCredential !== 'undefined' && navigator.credentials && typeof navigator.credentials.get === 'function';
function show(id){['ask','wait','dcwait','done'].forEach(function(s){$(s).hidden = s !== id;});}
function el(tag, text, cls){var e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e;}
function list(v){return v.split(/[,\s]+/).filter(Boolean);}
function headers(){var h = {'Content-Type':'application/json'}; if ($('code')) h['Authorization'] = 'Bearer ' + $('code').value; return h;}
function post(url, body){
  return fetch(url,{method:'POST',headers:headers(),body:JSON.stringify(body)}).then(function(r){
    return r.json().then(function(j){ if (!r.ok) throw new Error(j.error_description || ('HTTP ' + r.status)); return j; });
  });
}
function choose(){
  current = presets.filter(function(p){return p.id === $('preset').value;})[0];
  if (!current) return;
  $('presetDetail').textContent = current.detail;
  var dcql = current.kind === 'dcql', zkp = current.kind === 'zkpassport';
  $('twdiwFields').hidden = current.kind !== 'twdiw';
  $('fieldsBox').hidden = dcql || zkp;
  $('zkpBox').hidden = !zkp;
  $('typeBox').hidden = !current.typeInput;
  $('claimsBox').hidden = !current.claimsInput;
  $('extraClaims').value = '';
  $('dcqlBox').hidden = !dcql;
  $('policyBox').hidden = !dcql;
  $('dcqlBox').open = current.id === 'custom';
  if (dcql) $('dcql').value = JSON.stringify(current.dcql, null, 2);
  pickForm();
  bondsForm();
  holderLevel();
  $('dcapi').disabled = !dcql || !hasDcApi || !!current.typeInput || !!current.bonds;
  $('dcapiHint').textContent = zkp ? 'zkPassport 由持有人的 App 經 zkPassport 的轉送伺服器回應，不經瀏覽器數位憑證 API。' :
    !dcql ? '數位憑證皮夾的官方方言不支援瀏覽器數位憑證 API。' :
    current.typeInput ? 'W3C 憑證不會出現在系統的數位憑證選擇器，請用 QR Code 或連結。' :
    current.bonds ? 'Bonds 文件衍生的問題只能放在連結的請求內，請用 QR Code 或連結。' :
    !hasDcApi ? '這個瀏覽器不支援數位憑證 API（需 Chrome 或 Edge 141 以上、Safari 26 以上）。' : '只要求 mdoc 證件時，也會以 ISO 18013-7 附錄 C 請求。';
}
function w3cEdit(){
  if (!current || !current.typeInput) return;
  var q = JSON.parse(JSON.stringify(current.dcql));
  var c = q.credentials[0], t = $('w3cType').value.trim(), f = list($('w3cClaims').value);
  c.meta = {type_values: [t ? [t] : ['VerifiableCredential']]};
  if (f.length) c.claims = f.map(function(n){return {path:['credentialSubject', n]};}); else delete c.claims;
  $('dcql').value = JSON.stringify(q, null, 2);
}
['w3cType','w3cClaims'].forEach(function(id){$(id).addEventListener('input', w3cEdit);});
var holderBefore = null;
function holderBox(){ return document.querySelector('input[name=accept][value=HOLDER_DERIVED]'); }
// A holder-derived answer (a Bonds question, the identity bundle) is accepted only at that level, so it is ticked;
// leaving it puts the level back as it was before.
function holderLevel(){
  if (!current.holderDerived) { if (holderBefore !== null) { holderBox().checked = holderBefore; holderBefore = null; } return; }
  if (holderBefore === null) holderBefore = holderBox().checked;
  holderBox().checked = true;
}
function pathKey(p){ return JSON.stringify(p); }
function catalogType(){ return current && current.catalog ? catalog[current.catalog] : null; }
function presetPaths(){ return (current.dcql.credentials[0].claims || []).map(function(k){ return pathKey(k.path); }); }
// The claims of the preset's credential type as check boxes, the preset's own claims ticked; a claim the catalog
// lists under several kinds of document shows under each and they tick together.
function pickForm(){
  var box = $('pickList'), type = catalogType(); box.textContent = '';
  $('pickBox').hidden = !type;
  if (!type) return;
  var chosen = presetPaths(), listed = {}, group = null;
  function row(path, label){
    var key = pathKey(path), l = el('label', null, 'inline'), i = document.createElement('input');
    i.type = 'checkbox'; i.name = 'pick'; i.value = key; i.checked = chosen.indexOf(key) >= 0;
    i.addEventListener('change', function(){
      Array.prototype.forEach.call(document.querySelectorAll('input[name=pick]'), function(o){ if (o.value === key) o.checked = i.checked; });
      claimsEdit();
    });
    l.appendChild(i); l.appendChild(el('span', label)); l.appendChild(el('code', path.join('.')));
    box.appendChild(l); listed[key] = true;
  }
  type.fields.forEach(function(f){
    if ((f.group || null) !== group) { group = f.group || null; if (group) box.appendChild(el('p', group, 'group')); }
    row(f.path, f.label);
  });
  // A preset claim the catalog does not list still shows, so the choice covers the whole query.
  current.dcql.credentials[0].claims && current.dcql.credentials[0].claims.forEach(function(k){ if (!listed[pathKey(k.path)]) row(k.path, k.path[k.path.length - 1]); });
}
function pickedPaths(){
  var seen = {}, out = [];
  Array.prototype.forEach.call(document.querySelectorAll('input[name=pick]:checked'), function(i){ if (!seen[i.value]) { seen[i.value] = true; out.push(JSON.parse(i.value)); } });
  return out;
}
// The query for the ticked claims: the preset's own when the choice is unchanged (with its fallback claim sets);
// otherwise the ticked claims, and for a credential that may lack some of them a second claim set of the claims every
// credential of the type has.
function baseQuery(){
  var q = JSON.parse(JSON.stringify(current.dcql)), type = catalogType();
  if (!type) return q;
  var picked = pickedPaths(), keys = picked.map(pathKey), preset = presetPaths(), c = q.credentials[0];
  if (keys.length === preset.length && keys.every(function(k){ return preset.indexOf(k) >= 0; })) return q;
  var sets = !!c.claim_sets;
  c.claims = picked.map(function(p, i){ return sets ? {id: 'c' + i, path: p} : {path: p}; });
  delete c.claim_sets;
  if (sets && c.claims.length) {
    var always = {};
    type.fields.forEach(function(f){ if (f.always) always[pathKey(f.path)] = true; });
    var all = c.claims.map(function(k){ return k.id; });
    var fallback = c.claims.filter(function(k){ return always[pathKey(k.path)]; }).map(function(k){ return k.id; });
    c.claim_sets = [all];
    if (fallback.length && fallback.length < all.length) c.claim_sets.push(fallback);
  }
  return q;
}
function claimsEdit(){
  if (!current || (!current.claimsInput && !catalogType())) return;
  var q = baseQuery(), c = q.credentials[0];
  if (current.claimsInput) list($('extraClaims').value).forEach(function(n, i){
    c.claims = c.claims || [];
    if (c.claims.some(function(k){ return k.path.length === 1 && k.path[0] === n; })) return;
    var id = 'extra' + i;
    c.claims.push(c.claim_sets ? {id: id, path: [n]} : {path: [n]});
    if (c.claim_sets) c.claim_sets.forEach(function(set){ set.push(id); });
  });
  $('dcql').value = JSON.stringify(q, null, 2);
}
$('extraClaims').addEventListener('input', claimsEdit);
function bondsForm(){
  var box = $('bondsParams'); box.textContent = '';
  $('bondsBox').hidden = !current.bonds;
  if (!current.bonds) return;
  current.bonds.params.forEach(function(p){
    var l = document.createElement('label'); l.htmlFor = 'bp_' + p.name; l.textContent = p.label; box.appendChild(l);
    var i = document.createElement('input'); i.type = 'text'; i.id = 'bp_' + p.name; i.maxLength = 40; i.placeholder = p.placeholder;
    i.addEventListener('input', bondsEdit); box.appendChild(i);
  });
  bondsEdit();
}
function bondsValue(name){ var i = $('bp_' + name); return i ? i.value.trim() : ''; }
function bondsEdit(){
  if (!current || !current.bonds) return;
  var q = JSON.parse(JSON.stringify(current.dcql));
  q.credentials[0].claims = current.bonds.claims.filter(function(c){ return !c.needs || bondsValue(c.needs); })
    .map(function(c){ return {path: [c.claim]}; });
  $('dcql').value = JSON.stringify(q, null, 2);
}
function bondsRule(){
  if (!current.bonds) return null;
  var params = {};
  current.bonds.params.forEach(function(p){
    var v = bondsValue(p.name);
    if (v) params[p.name] = v; else if (p.required) throw new Error('請填寫「' + p.label + '」');
  });
  return {id: current.bonds.rule, params: params};
}
$('preset').addEventListener('change', choose);
function standardBody(mode){
  if (catalogType() && !pickedPaths().length && !(current.claimsInput && list($('extraClaims').value).length)) throw new Error('請至少勾選一個要揭露的欄位');
  var dcql;
  try { dcql = JSON.parse($('dcql').value); } catch (e) { throw new Error('DCQL 不是正確的 JSON'); }
  var accept = Array.prototype.slice.call(document.querySelectorAll('input[name=accept]:checked')).map(function(c){return c.value;});
  if (!accept.length) throw new Error('請至少勾選一個接受的保證層級');
  return {mode: mode, dcql: dcql, title: current.title, purpose: $('purpose').value, accept: accept, risk: $('risk').value,
    clientIdPrefix: $('prefix').value, responseMode: $('encrypt').checked ? 'direct_post.jwt' : 'direct_post', bondsRule: bondsRule()};
}
// Ends a session the page no longer waits for (cancelled, replaced by a new attempt, or the page closed), so the
// holder's wallet can no longer answer it and it stops counting against this address's open sessions.
function endSession(ns, s){
  if (!ns || !s || !s.sessionId) return;
  var url = ns + '/sessions/' + s.sessionId + '/cancel?token=' + encodeURIComponent(s.token);
  if (document.visibilityState === 'hidden' && navigator.sendBeacon) { navigator.sendBeacon(url); return; }
  fetch(url, {method:'POST', keepalive:true}).catch(function(){});
}
function endCurrent(){ if (session) endSession(api, session); session = null; }
window.addEventListener('pagehide', function(){ endCurrent(); });
// A page restored from the back-forward cache had its session ended on pagehide: back to the request form.
window.addEventListener('pageshow', function(e){
  if (!e.persisted || session) return;
  if (dcAttempt) { dcAttempt.abort(); dcAttempt = null; }
  if (!$('wait').hidden || !$('dcwait').hidden) {
    attempts++; clearTimeout(timer); progress('');
    var err = $('askError'); err.textContent = '離開頁面時已結束上一次查驗，請重新建立'; err.hidden = false; show('ask');
  }
});
function fail(e){ var err = $('askError'); err.textContent = '無法建立查驗：' + e.message; err.hidden = false; show('ask'); }
$('start').addEventListener('click',function(){
  $('askError').hidden = true;
  // Each attempt keeps its own API namespace; an answer to an attempt that a newer one or a cancellation replaced is
  // ignored, so it can neither take over the page nor be polled under another API.
  endCurrent();
  var mine = ++attempts, ns, req;
  try {
    if (current.kind === 'dcql') { ns = '/api/vp'; req = post(ns + '/sessions', standardBody('link')); }
    else if (current.kind === 'zkpassport') { ns = '/api/zkpassport'; req = post(ns + '/sessions', zkpBody()); }
    else {
      ns = '/api/oidvp';
      var body = {kind: current.kind, fields: list($('fields').value), purpose: $('purpose').value};
      if (current.kind === 'twdiw') { body.cardType = $('cardType').value.trim(); body.cardName = $('cardName').value.trim(); }
      req = post(ns + '/sessions', body);
    }
  } catch (e) { return fail(e); }
  req.then(function(j){
    if (mine !== attempts) { endSession(ns, j); return; }
    api = ns; session = j;
    if (j.links) waitLinks(); else { $('qrTabs').textContent = ''; $('links').textContent = ''; $('qr').hidden = true; progress(ZKP_STATES.connecting); show('wait'); }
    poll();
  }).catch(function(e){ if (mine === attempts) fail(e); });
});
function zkpBody(){
  var age = $('zkpAge').value.trim();
  if (age && !/^[0-9]{1,3}$/.test(age)) throw new Error('年齡請填數字');
  var fields = Array.prototype.slice.call(document.querySelectorAll('input[name=zkpField]:checked')).map(function(c){return c.value;});
  var body = {disclose: fields, nationalityIn: list($('zkpNationality').value.toUpperCase()), issuingCountryIn: list($('zkpIssuing').value.toUpperCase()),
    purpose: $('purpose').value, devMode: $('zkpDev').checked, faceMatch: $('zkpFace').checked, strict: $('zkpStrict').checked};
  if (age) body.minAge = parseInt(age, 10);
  return body;
}
function progress(text){ var p = $('progress'); p.textContent = text || ''; p.hidden = !text; }
function waitLinks(){
  var tabs = $('qrTabs'), links = $('links');
  tabs.textContent = ''; links.textContent = '';
  var scannable = session.links.filter(function(l){return l.url.indexOf('intent:') !== 0;});
  scannable.forEach(function(l, i){
    var b = el('button', l.label, i === 0 ? '' : 'secondary');
    b.addEventListener('click', function(){ setQr(l.id); });
    tabs.appendChild(b);
  });
  session.links.forEach(function(l){
    var a = el('a', l.label, 'button secondary'); a.href = l.url; links.appendChild(a);
    if (l.note) links.appendChild(el('p', l.note, 'hint'));
  });
  setQr(scannable.length ? scannable[0].id : '');
  $('qr').hidden = !scannable.length;
  progress('');
  show('wait');
}
function setQr(id){
  if (!session) return;
  qrLink = id;
  Array.prototype.forEach.call($('qrTabs').children, function(b, i){
    var l = session.links.filter(function(x){return x.url.indexOf('intent:') !== 0;})[i];
    b.className = l && l.id === id ? '' : 'secondary';
  });
  $('qr').src = api + '/sessions/' + session.sessionId + '/qr.svg?link=' + encodeURIComponent(id) + '&token=' + encodeURIComponent(session.token);
}
function poll(){
  clearTimeout(timer);
  if (!session) return;
  // A response that arrives after the page cancelled or replaced this session must not touch the newer one.
  var mine = session;
  var left = Math.max(0, Math.round((session.expiresAt - Date.now()) / 1000));
  $('countdown').textContent = left > 0 ? ('請在 ' + Math.floor(left / 60) + ' 分 ' + (left % 60) + ' 秒內出示') : '請求已過期';
  fetch(api + '/sessions/' + session.sessionId + '?token=' + encodeURIComponent(session.token)).then(function(r){
    if (r.status === 404) return {state: 'gone'};
    return r.json();
  }).then(function(j){
    if (session !== mine) return;
    if (j.state === 'gone') { $('countdown').textContent = '伺服器已沒有這次查驗（已結束或伺服器重新啟動），請重新建立'; progress(''); session = null; return; }
    if (j.state === 'done') return result(j.result);
    if (j.state === 'expired') { $('countdown').textContent = '請求已過期，這次查驗已結束，請重新建立'; progress(''); session = null; return; }
    if (j.state === 'scanned') progress('持卡人的錢包已取得請求，等待持卡人同意出示…');
    if (api === '/api/zkpassport') {
      if (j.state === 'failed' || j.state === 'rejected') { progress(''); $('countdown').textContent = (ZKP_FAIL[j.code || j.state] || ('無法完成：' + (j.code || j.state))) + '；這次查驗已結束'; session = null; return; }
      if (j.links && !session.links) { session.links = j.links; waitLinks(); }
      var text = ZKP_STATES[j.state] || '';
      if (j.state === 'receiving') text += '（' + j.received + ' / ' + j.total + '）';
      progress(text);
    }
    timer = setTimeout(poll, 2000);
  }).catch(function(){ if (session === mine) timer = setTimeout(poll, 4000); });
}
$('dcapi').addEventListener('click',function(){
  $('askError').hidden = true;
  var body;
  try { body = standardBody('dcapi'); } catch (e) { return fail(e); }
  endCurrent();
  attempts++; api = '/api/vp';
  if (dcAttempt) dcAttempt.abort();
  // Each attempt keeps its own session and abort signal, so a cancelled one can neither answer nor end a newer one.
  var attempt = new AbortController(), mine = null;
  dcAttempt = attempt;
  post('/api/vp/sessions', body).then(function(j){
    if (attempt.signal.aborted) throw attempt.signal.reason || new Error('aborted');
    mine = j; session = j; show('dcwait');
    return navigator.credentials.get({digital: j.dcApi.digital, mediation: 'required', signal: attempt.signal});
  }).then(function(cred){
    if (attempt.signal.aborted) throw attempt.signal.reason || new Error('aborted');
    if (!cred) throw new Error('沒有收到證件');
    var data = typeof cred.data === 'string' ? JSON.parse(cred.data) : cred.data;
    return post('/api/vp/sessions/' + mine.sessionId + '/dcapi?token=' + encodeURIComponent(mine.token), {protocol: cred.protocol, data: data});
  }).then(function(j){ if (!attempt.signal.aborted) { mine.done = true; result(j.result); } }).catch(function(e){
    if (attempt.signal.aborted) return;
    // The picker closed or the answer was refused: this attempt is over, so is its session.
    if (mine && !mine.done) endSession('/api/vp', mine);
    if (session === mine) session = null;
    // Creating the session can fail (access code, busy); closing the system picker is a cancellation.
    if (e && (e.name === 'AbortError' || e.name === 'NotAllowedError')) e = new Error('已取消或未選擇證件');
    fail(e);
  }).then(function(){ if (dcAttempt === attempt) dcAttempt = null; });
});
function checksTable(title, list){
  var box = el('div');
  if (!list || !list.length) return box;
  box.appendChild(el('h3', title));
  var t = el('table');
  list.forEach(function(c){
    var tr = el('tr'); tr.appendChild(el('td', CHECKS[c.name] || c.name));
    var td = el('td'); td.appendChild(el('span', STATUS[c.status] || c.status, c.status)); if (c.detail) td.appendChild(document.createTextNode('　' + c.detail));
    tr.appendChild(td); t.appendChild(tr);
  });
  box.appendChild(t); return box;
}
function standardResult(r, d){
  if (r.protocol) d.appendChild(el('p', '出示方式：' + r.protocol, 'hint'));
  if (r.testEnvironment) d.appendChild(el('p', '含測試環境發行的證件，不代表正式身分。', 'hint'));
  d.appendChild(checksTable('請求層級的檢查', r.sessionChecks));
  (r.credentials || []).forEach(function(c){
    var box = el('div', null, 'cred');
    box.appendChild(el('h3', c.type + '（' + c.format + '）'));
    var tags = el('p');
    tags.appendChild(el('span', c.passed ? '通過' : '未通過', 'tag ' + (c.passed ? 'PASS' : 'FAIL')));
    if (c.assurance) tags.appendChild(el('span', LEVELS[c.assurance] || c.assurance, 'tag'));
    tags.appendChild(el('span', '查驗規則：' + (STATUS[c.rule.status] || c.rule.status), 'tag ' + c.rule.status));
    tags.appendChild(el('span', '狀態：' + (FINDING[c.status.finding] || c.status.finding) + '，' + (VERDICT[c.status.verdict] || c.status.verdict), 'tag'));
    tags.appendChild(el('span', '發行端 ' + c.issuer.tier + (c.issuer.anchor ? '：' + c.issuer.anchor : '') + (c.issuer.environment ? '（' + c.issuer.environment + '）' : ''), 'tag'));
    box.appendChild(tags);
    if (c.rule.detail) box.appendChild(el('p', c.rule.detail, 'hint'));
    if (c.claims && c.claims.length) {
      box.appendChild(el('h3', '揭露的欄位'));
      var t = el('table');
      c.claims.forEach(function(f){ var tr = el('tr'); tr.appendChild(el('td', f.name)); tr.appendChild(el('td', f.value)); t.appendChild(tr); });
      box.appendChild(t);
    }
    box.appendChild(checksTable('檢查項目', c.checks));
    box.appendChild(checksTable('證據', c.evidence));
    d.appendChild(box);
  });
}
function rows(title, list){
  var box = el('div');
  if (!list || !list.length) return box;
  box.appendChild(el('h3', title));
  var t = el('table');
  list.forEach(function(f){ var tr = el('tr'); tr.appendChild(el('td', f.name)); tr.appendChild(el('td', f.value)); t.appendChild(tr); });
  box.appendChild(t); return box;
}
function zkpResult(r, d){
  var tags = el('p');
  tags.appendChild(el('span', r.verified ? '證明有效' : '證明無效', 'tag ' + (r.verified ? 'PASS' : 'FAIL')));
  if (r.version) tags.appendChild(el('span', '電路 ' + r.version, 'tag'));
  if (r.devMode) tags.appendChild(el('span', '測試證件', 'tag WARN'));
  if (r.faceMatch) tags.appendChild(el('span', '人臉比對：' + r.faceMatch.kind + (r.faceMatch.strict ? '（嚴格）' : '') + '，' + r.faceMatch.environment, 'tag'));
  d.appendChild(tags);
  d.appendChild(rows('揭露的欄位', r.disclosed));
  d.appendChild(rows('證明的條件', r.conditions));
  var info = [];
  if (r.proofDate) info.push({name:'證明日期', value: new Date(r.proofDate * 1000).toLocaleDateString()});
  if (r.uniqueIdentifier) info.push({name:'本網站專屬識別碼' + (r.identifierType ? '（' + r.identifierType + '）' : ''), value: r.uniqueIdentifier});
  if (r.csca) info.push({name:'簽發國根憑證', value: (r.csca.countries || []).join('、') + '：登錄中 ' + r.csca.inPackage + ' 把，' + r.csca.anchored + ' 把在本伺服器的信任錨點' + (r.csca.error ? '（' + r.csca.error + '）' : '')});
  if (r.registryAsOf) info.push({name:'登錄狀態', value:'無法連線登錄，採用 ' + new Date(r.registryAsOf * 1000).toLocaleString() + ' 的紀錄'});
  d.appendChild(rows('驗證資訊', info));
  if (r.errors && r.errors.length) { d.appendChild(el('h3', '與請求不符的項目')); var u = el('ul'); r.errors.forEach(function(e){ u.appendChild(el('li', e)); }); d.appendChild(u); }
}
function twdiwResult(r, d){
  var t = el('table');
  (r.fields || []).forEach(function(f){ var tr = el('tr'); tr.appendChild(el('td', f.name)); tr.appendChild(el('td', f.value)); t.appendChild(tr); });
  d.appendChild(t);
  var n = el('ul'); (r.notes || []).forEach(function(s){ n.appendChild(el('li', s)); }); d.appendChild(n);
  var who = [];
  if (r.issuerName) who.push('發卡者：' + r.issuerName);
  if (r.issuerTier) who.push('信任等級 ' + r.issuerTier);
  if (r.issuer) who.push(r.issuer);
  d.appendChild(el('p', who.join('，'), 'hint'));
}
function result(r){
  clearTimeout(timer);
  var v = $('verdict'); v.textContent = r.summary; v.className = 'verdict ' + (r.accepted ? 'ok' : 'bad');
  var d = $('detail'); d.textContent = '';
  if (r.credentials || r.sessionChecks) standardResult(r, d); else if (r.disclosed) zkpResult(r, d); else twdiwResult(r, d);
  last = session && r.browserProofs > 0 && zkWeb ? {api: api, id: session.sessionId, token: session.token, count: r.browserProofs} : null;
  zkReset();
  session = null; show('done');
}
function zkReset(){
  zkWorkers.forEach(function(w){ w.terminate(); }); zkWorkers = [];
  $('zkBox').hidden = !last;
  $('zkRun').disabled = false;
  $('zkSummary').textContent = last ? ('伺服器驗過 ' + last.count + ' 個零知識證明，可在瀏覽器再驗一次。') : '';
  $('zkSummary').className = '';
  $('zkTable').textContent = '';
  $('zkReleases').textContent = zkReleases.length ? ('瀏覽器驗證程式：' + zkReleases.map(function(r){ return r.npm + ' ' + r.version + '（aztec-packages ' + String(r.revision || '').slice(0, 8) + '）'; }).join('；')) : '';
}
$('zkRun').addEventListener('click', function(){
  if (!last) return;
  var run = last;
  $('zkRun').disabled = true;
  $('zkSummary').textContent = '下載證明…';
  fetch(run.api + '/sessions/' + run.id + '/proofs?token=' + encodeURIComponent(run.token)).then(function(r){
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).then(function(j){
    var proofs = j.proofs || [], t = $('zkTable'), cells = [], done = 0, passed = 0, groups = {};
    if (!proofs.length) throw new Error('沒有可在瀏覽器驗證的證明');
    proofs.forEach(function(p, i){
      var tr = el('tr'), state = el('td', '等待中');
      tr.appendChild(el('td', p.label)); tr.appendChild(state); t.appendChild(tr); cells.push(state);
      (groups[p.backend] = groups[p.backend] || []).push(i);
    });
    $('zkSummary').textContent = '在瀏覽器驗證 ' + proofs.length + ' 個證明…';
    function finish(){
      if (done < proofs.length) return;
      var ok = passed === proofs.length;
      $('zkSummary').textContent = ok ? ('瀏覽器驗證：' + proofs.length + ' 個證明全部有效，與伺服器的結果一致') : ('瀏覽器驗證：' + (proofs.length - passed) + ' 個證明無效或無法驗證');
      $('zkSummary').className = ok ? 'PASS' : 'FAIL';
    }
    Object.keys(groups).forEach(function(backend){
      var dir = ZK_DIRS[backend], idx = groups[backend];
      var failAll = function(msg){ idx.forEach(function(i){ if (cells[i].dataset.done) return; cells[i].dataset.done = '1'; cells[i].textContent = '無法驗證：' + msg; cells[i].className = 'FAIL'; done++; }); finish(); };
      if (!dir) return failAll('不支援的版本 ' + backend);
      var w;
      try { w = new Worker('/verify/zk/' + dir + '/verifier.js'); } catch (e) { return failAll(e.message); }
      zkWorkers.push(w);
      idx.forEach(function(i){ cells[i].textContent = '驗證中'; });
      w.onmessage = function(ev){
        var m = ev.data;
        if (m.type === 'result') {
          var c = cells[idx[m.index]];
          c.dataset.done = '1';
          c.textContent = m.verified ? ('有效（' + m.ms + ' ms，金鑰 SHA-256 ' + String(m.vkSha256 || '').slice(0, 16) + '…）') : ('無效' + (m.error ? '：' + m.error : ''));
          c.className = m.verified ? 'PASS' : 'FAIL';
          done++; if (m.verified) passed++;
          finish();
        } else if (m.type === 'error') { failAll(m.message); w.terminate(); }
        else if (m.type === 'done') w.terminate();
      };
      w.onerror = function(e){ failAll(e.message || '無法執行 WebAssembly'); };
      w.postMessage({proofs: idx.map(function(i){ return proofs[i]; })});
    });
  }).catch(function(e){ $('zkSummary').textContent = '無法在瀏覽器驗證：' + e.message; $('zkSummary').className = 'FAIL'; $('zkRun').disabled = false; });
});
$('cancel').addEventListener('click',function(){
  endCurrent();
  attempts++; clearTimeout(timer); progress(''); show('ask');
});
$('dcCancel').addEventListener('click',function(){ if (dcAttempt) { dcAttempt.abort(); dcAttempt = null; } endCurrent(); show('ask'); });
$('again').addEventListener('click',function(){ last = null; zkReset(); show('ask'); });
fetch('/api/vp/presets').then(function(r){ return r.json(); }).then(function(j){
  standard = j.standard;
  (j.catalog || []).forEach(function(t){ catalog[t.id] = t; });
  zkWeb = !!j.zkWeb; zkReleases = j.zkWebReleases || [];
  presets = j.presets.filter(function(p){ return standard || p.kind !== 'dcql'; });
  var sel = $('preset'), groups = {};
  presets.forEach(function(p){
    if (!groups[p.group]) { groups[p.group] = el('optgroup'); groups[p.group].label = p.group; sel.appendChild(groups[p.group]); }
    var o = el('option', p.title); o.value = p.id; groups[p.group].appendChild(o);
  });
  choose();
});
})();
"""

    val PRIVACY = """<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>隱私說明</title><style>$STYLE</style></head><body><main>
<h1>隱私說明</h1>
<section>
<ul>
<li>持卡人出示的欄位只保存在伺服器記憶體中，查驗請求到期後最多再保留五分鐘，供建立查驗的頁面讀取，之後刪除。</li>
<li>伺服器不寫入出示內容、欄位值或持卡人識別資料的紀錄，也不轉交第三方。</li>
<li>只顯示查驗方要求的欄位；皮夾多送的欄位不會顯示或保存。</li>
<li>為檢查卡片是否被撤銷，伺服器會向發卡者的狀態清單與數位發展部的信任清單查詢，查詢內容不含欄位值。</li>
<li>以瀏覽器數位憑證 API 出示時，加密的回應由這個頁面轉交伺服器解密與檢查，請求綁定這個網站的網址。</li>
<li>zkPassport 的請求經 zkPassport 的轉送伺服器（端對端加密）往返，伺服器只收到證明與證明揭露的欄位。</li>
<li>選擇在瀏覽器重新驗證時，這個頁面向伺服器取得零知識證明與驗證金鑰（不含揭露的欄位），在這台裝置以 WebAssembly 檢查，不傳給其他網站。</li>
</ul>
<p><a href="/verify">回到網頁查驗</a></p>
</section></main></body></html>"""
}
