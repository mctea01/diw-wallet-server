package diw.server

/**
 * The verifier's web page (docs/DESIGN.md 3.6): pick a credential, then let the holder present it by QR code, by a
 * link that opens this wallet or the card's official client on the same device, or through the browser's Digital
 * Credentials API; then the verdict, check by check. No external resources.
 *
 * No text is written here: the markup names messages of i18n/<language>.json (`data-t` for an element's text,
 * `data-t-placeholder`, `data-t-alt`, `data-t-value` and `data-t-aria-label` for an attribute), which the server fills in
 * and the script fills in again when the language is switched.
 */
object VerifierPage {
    private const val STYLE = """
:root{--sans:system-ui,-apple-system,"Segoe UI",sans-serif}
:root:lang(zh-TW){--sans:system-ui,-apple-system,"Noto Sans TC","PingFang TC","Microsoft JhengHei",sans-serif}
:root:lang(zh-CN){--sans:system-ui,-apple-system,"Noto Sans SC","PingFang SC","Microsoft YaHei",sans-serif}
:root:lang(ja){--sans:system-ui,-apple-system,"Noto Sans JP","Hiragino Sans","Yu Gothic UI",Meiryo,sans-serif}
:root:lang(ko){--sans:system-ui,-apple-system,"Noto Sans KR","Apple SD Gothic Neo","Malgun Gothic",sans-serif}
:root{--bg:#f6f7f9;--fg:#1b1f24;--muted:#5b6472;--card:#fff;--line:#d8dde3;--accent:#3f51b5;--on-accent:#fff;--ok:#1b7a3d;--bad:#b3261e;--warn:#9a5b00}
@media (prefers-color-scheme:dark){:root{--bg:#121417;--fg:#e6e8eb;--muted:#9aa3ad;--card:#1c1f24;--line:#30353c;--accent:#8c9eff;--on-accent:#10132b;--ok:#5fd38a;--bad:#ff8a80;--warn:#ffb74d}}
*{box-sizing:border-box}a{color:var(--accent)}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 var(--sans)}
main{max-width:720px;margin:0 auto;padding:24px 16px 48px}h1{font-size:1.4rem;margin:0 0 4px}h2{font-size:1.1rem;margin:0 0 8px}h3{font-size:1rem;margin:16px 0 6px}p.sub{color:var(--muted);margin:0 0 20px}
section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
label{display:block;font-weight:600;margin:12px 0 4px}label.inline{display:flex;gap:8px;align-items:center;font-weight:400;margin:6px 0}
input[type=text],input[type=password],select,textarea{width:100%;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit}
textarea{font:13px/1.4 ui-monospace,Consolas,monospace;min-height:160px}textarea.short{min-height:72px}.sub{margin:0 0 0 24px}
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
.lang{display:flex;flex-wrap:wrap;gap:4px 12px;justify-content:flex-end;align-items:center;font-size:.875rem;margin:0 0 8px}.lang label{margin:0;font-weight:400;color:var(--muted)}.lang select{width:auto;padding:4px 8px}
td .detail{margin-left:.6em}code{overflow-wrap:anywhere}ul{padding-left:20px;margin:8px 0}.error{color:var(--bad);margin-top:12px}[hidden]{display:none!important}
"""

    private val TEXT = Regex("<[a-z0-9]+\\b[^<>]*? data-t=\"([a-z0-9_]+)\"[^<>]*>")
    private val ATTRIBUTE = Regex(" data-t-([a-z-]+)=\"([a-z0-9_]+)\"")

    private fun escape(text: String): String = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")

    /** [template] with the messages it names in [language]. */
    private fun fill(template: String, language: String): String {
        val texts = TEXT.replace(template) { it.value + escape(VerifierText.text(language, it.groupValues[1])) }
        return ATTRIBUTE.replace(texts) { it.value + " ${it.groupValues[1]}=\"${escape(VerifierText.text(language, it.groupValues[2]))}\"" }
    }

    private fun selfName(language: String): String = VerifierText.text(language, "language_self")

    fun html(language: String, needsCode: Boolean, standard: StandardVerifier?): String = fill("""<!doctype html>
<html lang="$language"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title data-t="page_title"></title><style>$STYLE</style></head><body><main>
<div class="lang"><label for="lang" data-t="language"></label><select id="lang">${VerifierText.languages.joinToString("") { """<option value="$it" lang="$it"${if (it == language) " selected" else ""}>${selfName(it)}</option>""" }}</select></div>
<h1 data-t="page_title"></h1>
<p class="sub" data-t="page_intro"></p>
<section id="ask">
  <h2 data-t="step_credential"></h2>
  <select id="preset" data-t-aria-label="credential"></select>
  <p class="hint" id="presetDetail"></p>
  <div id="twdiwFields" hidden>
    <label for="cardType" data-t="card_type"></label>
    <input type="text" id="cardType" maxlength="80" data-t-placeholder="card_type_example">
    <p class="hint" data-t="card_type_hint"></p>
    <label for="cardName" data-t="card_name"></label>
    <input type="text" id="cardName" maxlength="60" data-t-placeholder="card_name_hint">
  </div>
  <div id="typeBox" hidden>
    <label for="w3cType" data-t="w3c_type"></label>
    <input type="text" id="w3cType" maxlength="200" data-t-placeholder="w3c_type_example">
    <label for="w3cClaims" data-t="fields_optional"></label>
    <input type="text" id="w3cClaims" data-t-placeholder="w3c_claims_hint">
  </div>
  <div id="zkpBox" hidden>
    <label data-t="zkp_fields"></label>
    <label class="inline"><input type="checkbox" name="zkpField" value="fullname"><span data-t="zkp_fullname"></span></label>
    <label class="inline"><input type="checkbox" name="zkpField" value="nationality"><span data-t="zkp_nationality"></span></label>
    <label class="inline"><input type="checkbox" name="zkpField" value="birthdate"><span data-t="zkp_birthdate"></span></label>
    <label class="inline"><input type="checkbox" name="zkpField" value="expiry_date"><span data-t="zkp_expiry"></span></label>
    <label class="inline"><input type="checkbox" name="zkpField" value="document_number"><span data-t="zkp_number"></span></label>
    <label class="inline"><input type="checkbox" name="zkpField" value="gender"><span data-t="zkp_gender"></span></label>
    <label for="zkpAge" data-t="zkp_age"></label>
    <input type="text" id="zkpAge" inputmode="numeric" maxlength="3" data-t-placeholder="zkp_age_example">
    <label for="zkpNationality" data-t="zkp_nationality_in"></label>
    <input type="text" id="zkpNationality" data-t-placeholder="zkp_nationality_example">
    <label for="zkpIssuing" data-t="zkp_issuing_in"></label>
    <input type="text" id="zkpIssuing" data-t-placeholder="zkp_issuing_example">
    <label class="inline"><input type="checkbox" id="zkpFace"><span data-t="zkp_face"></span></label>
    <div id="zkpFaceBox" class="sub" hidden>
      <label class="inline"><input type="checkbox" id="zkpStrict"><span data-t="zkp_strict"></span></label>
      <label data-t="face_kinds"></label>
      <label class="inline" id="facePlatform"><input type="checkbox" name="faceKind" value="platform"><span data-t="face_platform"></span></label>
      <label class="inline"><input type="checkbox" name="faceKind" value="keyattest" id="faceKey"><span data-t="face_key"></span></label>
      <div id="faceAppsBox" hidden>
        <label for="faceApps" data-t="face_apps"></label>
        <textarea id="faceApps" class="short" spellcheck="false" data-t-placeholder="face_apps_example"></textarea>
      </div>
      <label class="inline"><input type="checkbox" name="faceKind" value="self"><span data-t="face_self"></span></label>
      <p class="hint" data-t="face_hint"></p>
    </div>
    <label class="inline"><input type="checkbox" id="zkpDev"><span data-t="zkp_dev"></span></label>
    <p class="hint" data-t="zkp_hint"></p>
  </div>
  <div id="ageBox" hidden>
    <label for="ageSource" data-t="age_source"></label>
    <select id="ageSource"><option value="government" data-t="age_source_government"></option><option value="selfIssued" data-t="age_source_self"></option></select>
    <label for="ageMin" data-t="age_min"></label>
    <input type="text" id="ageMin" inputmode="numeric" maxlength="3" value="18">
    <p class="hint" data-t="age_hint"></p>
  </div>
  <div id="pickBox" class="pick" hidden>
    <label data-t="fields"></label>
    <p class="hint" data-t="pick_hint"></p>
    <div id="pickList"></div>
  </div>
  <div id="fieldsBox" hidden>
    <label for="fields" id="fieldsLabel" data-t="fields"></label>
    <input type="text" id="fields" data-t-placeholder="fields_example">
    <p class="hint" data-t="fields_hint"></p>
  </div>
  <div id="claimsBox" hidden>
    <label for="extraClaims" data-t="extra_claims"></label>
    <input type="text" id="extraClaims" data-t-placeholder="extra_claims_example">
    <p class="hint" data-t="extra_claims_hint"></p>
  </div>
  <div id="bondsBox" hidden>
    <div id="bondsParams"></div>
    <p class="hint" data-t="bonds_hint"></p>
  </div>
  <details id="dcqlBox" hidden>
    <summary data-t="dcql_summary"></summary>
    <textarea id="dcql" spellcheck="false" aria-label="DCQL"></textarea>
    <p class="hint" data-t="dcql_hint"></p>
  </details>
  <div id="policyBox" hidden>
    <h2 style="margin-top:20px" data-t="step_rules"></h2>
    <label data-t="accept"></label>
    <label class="inline"><input type="checkbox" name="accept" value="TRUSTED_ISSUER" checked><span data-t="accept_trusted"></span></label>
    <label class="inline"><input type="checkbox" name="accept" value="DOCUMENT_DERIVED" checked><span data-t="accept_document"></span></label>
    <label class="inline"><input type="checkbox" name="accept" value="HOLDER_DERIVED"><span data-t="accept_holder"></span></label>
    <label class="inline"><input type="checkbox" name="accept" value="OTHER_ISSUER"><span data-t="accept_other"></span></label>
    <label class="inline"><input type="checkbox" name="accept" value="SANDBOX"><span data-t="accept_sandbox"></span></label>
    <label class="inline"><input type="checkbox" id="requireZk"><span data-t="require_zk"></span></label>
    <label for="risk" data-t="risk"></label>
    <select id="risk"><option value="LOW" data-t="risk_low"></option><option value="MEDIUM" selected data-t="risk_medium"></option><option value="HIGH" data-t="risk_high"></option></select>
    <label for="prefix" data-t="prefix"></label>
    <select id="prefix"><option value="x509_san_dns" data-t="prefix_san"></option><option value="x509_hash" data-t="prefix_hash"></option><option value="decentralized_identifier">decentralized_identifier（DID）</option>${if (standard?.federated != null) """<option value="openid_federation" data-t="prefix_federation"></option>""" else ""}</select>
    <label class="inline"><input type="checkbox" id="encrypt" checked><span data-t="encrypt"></span></label>
  </div>
  <div id="forwardBox" hidden>
    <label for="forward" data-t="forward"></label>
    <select id="forward"><option value="ask" selected data-t="forward_ask"></option><option value="always" data-t="forward_always"></option><option value="never" data-t="forward_never"></option></select>
    <p class="hint" id="forwardHint"></p>
  </div>
  <label for="purpose" data-t="purpose"></label>
  <input type="text" id="purpose" maxlength="100" data-t-value="purpose_default">
  <p class="hint" data-t="purpose_hint"></p>
  ${if (needsCode) """<label for="code" data-t="access_code"></label><input type="password" id="code" autocomplete="off"><p class="hint" data-t="access_code_hint"></p>""" else ""}
  <h2 style="margin-top:20px" data-t="step_present"></h2>
  <button id="start" data-t="start"></button>
  <button id="dcapi" class="secondary" data-t="dcapi_start"></button>
  <p class="hint" id="dcapiHint"></p>
  <p class="error" id="askError" hidden></p>
</section>
<section id="wait" hidden>
  <h2 data-t="wait_title"></h2>
  <p class="hint center" data-t="wait_scan"></p>
  <div class="tabs" id="qrTabs"></div>
  <img class="qr" id="qr" data-t-alt="qr_alt">
  <h3 id="openTitle" data-t="wait_open"></h3>
  <div class="links" id="links"></div>
  <p class="center" id="progress" hidden></p>
  <p class="center hint" id="countdown"></p>
  <p class="center"><button class="secondary" id="cancel" data-t="cancel"></button></p>
</section>
<section id="confirm" hidden>
  <h2 data-t="forward_title"></h2>
  <p id="confirmHosts"></p>
  <h3 data-t="forward_sent"></h3>
  <p id="confirmSent"></p>
  <h3 data-t="forward_risks"></h3>
  <ul id="confirmRisks"></ul>
  <p class="error" id="confirmProblem" hidden></p>
  <button id="confirmAllow" data-t="forward_allow"></button>
  <button id="confirmRefuse" class="secondary" data-t="forward_refuse"></button>
  <p class="hint" id="confirmState"></p>
</section>
<section id="dcwait" hidden>
  <h2 data-t="dcwait_title"></h2>
  <p class="hint" data-t="dcwait_hint"></p>
  <p class="center"><button class="secondary" id="dcCancel" data-t="cancel"></button></p>
</section>
<section id="done" hidden>
  <div class="verdict" id="verdict"></div>
  <p class="hint" id="resultLang" hidden></p>
  <div id="detail"></div>
  <div id="zkBox" class="cred" hidden>
    <h3 data-t="zk_title"></h3>
    <p class="hint" data-t="zk_intro"></p>
    <button id="zkRun" class="secondary" data-t="zk_run"></button>
    <p id="zkSummary"></p>
    <table id="zkTable"></table>
    <p class="hint" id="zkReleases"></p>
  </div>
  <button id="again" data-t="again"></button>
</section>
<p class="hint"><a id="privacy" href="/verify/privacy?lang=$language" data-t="privacy"></a>${standard?.let { """ &emsp;<span data-t="root_sha256"></span> <code>${it.x509.rootSha256}</code>""" } ?: ""}</p>
</main><script type="application/json" id="messages">${VerifierText.scriptMessages(language).toString().replace("<", "\\u003c")}</script><script src="/verify/app.js"></script></body></html>""", language)

    const val SCRIPT = """(function(){
'use strict';
var $ = function(id){return document.getElementById(id);};
var presets = [], current = null, session = null, api = '', timer = null, qrLink = '', standard = false, dcAttempt = null, attempts = 0;
var zkWeb = false, zkReleases = [], last = null, zkWorkers = [], catalog = {}, forwardTo = null, facePlatform = false, asking = null, followed = false, polls = 0;
var ZK_DIRS = {'bb-6.0.0':'bb6','bb-5.0.0':'bb5'};
// Core's names of the checks; the messages word them.
var CHECKS = {'signature and holder binding':'signature','issuer trust':'issuer','validFrom':'valid_from','validUntil':'valid_until','status':'status','KB-JWT aud':'kb_aud','KB-JWT iat':'kb_iat','key binding':'kb','type':'type','vct':'vct','requested claims':'claims','pseudonym':'pseudonym','state':'state','vp_token ids':'ids','requested credentials':'credentials'};
var M = JSON.parse($('messages').textContent), lang = document.documentElement.lang, switches = 0, resultLang = '';
var hasDcApi = typeof window.DigitalCredential !== 'undefined' && navigator.credentials && typeof navigator.credentials.get === 'function';
function show(id){['ask','wait','confirm','dcwait','done'].forEach(function(s){$(s).hidden = s !== id;});}
// A message by key and arguments (text, numbers, messages, lists of these, {time, date} in seconds, {param} for the
// label of a question's parameter), worded when shown.
function T(key){ return {key: key, args: Array.prototype.slice.call(arguments, 1)}; }
function known(prefix, value){ return M[prefix + value] ? T(prefix + value) : value; }
function word(v){
  if (v == null) return '';
  if (Array.isArray(v)) return v.map(word).join(M.sep_list);
  if (typeof v !== 'object') return String(v);
  if (v.time) { var d = new Date(v.time * 1000); return v.date ? d.toLocaleDateString(lang) : d.toLocaleString(lang); }
  if (v.param) return ((current && current.bonds ? current.bonds.params : []).filter(function(p){ return p.name === v.param; })[0] || {label: v.param}).label;
  return (M[v.key] || v.key).replace(/%([0-9])[$]s/g, function(all, i){ var a = (v.args || [])[i - 1]; return a == null ? all : word(a); });
}
// Shows text or a message in e; a message is worded again when the language is switched.
function tell(e, v){
  e.msg = v && typeof v === 'object' ? v : null;
  if (e.msg) e.setAttribute('data-m', ''); else e.removeAttribute('data-m');
  e.textContent = word(v);
}
function el(tag, text, cls){var e = document.createElement(tag); if (text != null) tell(e, text); if (cls) e.className = cls; return e;}
// A field of the server's JSON: its message when it has one, else its text.
function said(o, name){ return o[name + 'Msg'] || o[name]; }
function error(){ var m = T.apply(null, arguments), e = new Error(word(m)); e.msg = m; return e; }
function list(v){return v.split(/[,\s]+/).filter(Boolean);}
function headers(){var h = {'Content-Type':'application/json'}; if ($('code')) h['Authorization'] = 'Bearer ' + $('code').value; return h;}
function post(url, body){
  return fetch(url,{method:'POST',headers:headers(),body:JSON.stringify(body)}).then(function(r){
    return r.json().then(function(j){ if (!r.ok) throw M['err_' + j.error] ? error('err_' + j.error) : new Error(j.error_description || ('HTTP ' + r.status)); return j; });
  });
}
function selected(){ return presets.filter(function(p){return p.id === $('preset').value;})[0]; }
function choose(){
  current = selected();
  if (!current) return;
  $('presetDetail').textContent = current.detail;
  var dcql = current.kind === 'dcql', zkp = current.kind === 'zkpassport', age = current.kind === 'age';
  $('twdiwFields').hidden = current.kind !== 'twdiw';
  $('fieldsBox').hidden = dcql || zkp || age;
  $('zkpBox').hidden = !zkp;
  $('ageBox').hidden = !age;
  $('typeBox').hidden = !current.typeInput;
  $('claimsBox').hidden = !current.claimsInput;
  $('extraClaims').value = '';
  $('dcqlBox').hidden = !dcql;
  $('policyBox').hidden = !dcql;
  $('dcqlBox').open = current.id === 'custom';
  if (dcql) $('dcql').value = JSON.stringify(current.dcql, null, 2);
  pickForm(catalogType() ? presetPaths() : []);
  // With a list to choose from, the text box adds names the list lacks.
  $('fieldsLabel').setAttribute('data-t', catalogType() ? 'extra_claims' : 'fields');
  $('fieldsLabel').textContent = M[$('fieldsLabel').getAttribute('data-t')];
  $('fields').value = '';
  forwardForm();
  bondsForm();
  holderLevel();
  $('dcapi').disabled = !dcql || !hasDcApi || !!current.typeInput || !!current.bonds;
  tell($('dcapiHint'), T(zkp ? 'dcapi_no_zkp' : age ? 'dcapi_no_age' : !dcql ? 'dcapi_no_twdiw' : current.typeInput ? 'dcapi_no_w3c' : current.bonds ? 'dcapi_no_bonds' : !hasDcApi ? 'dcapi_no_browser' : 'dcapi_mdoc'));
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
// A preset without DCQL (a dialect of its own) ticks what the catalog marks for it.
function presetPaths(){
  if (!current.dcql) return catalogType().fields.filter(function(f){ return f.preset; }).map(function(f){ return pathKey(f.path); });
  return (current.dcql.credentials[0].claims || []).map(function(k){ return pathKey(k.path); });
}
// The claims of the preset's credential type as check boxes, the chosen ones ticked; a claim the catalog lists under
// several kinds of document shows under each and they tick together.
function pickForm(chosen){
  var box = $('pickList'), type = catalogType(); box.textContent = '';
  $('pickBox').hidden = !type;
  if (!type) return;
  var listed = {}, group = null;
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
  current.dcql && current.dcql.credentials[0].claims && current.dcql.credentials[0].claims.forEach(function(k){ if (!listed[pathKey(k.path)]) row(k.path, k.path[k.path.length - 1]); });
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
  if (!current || !current.dcql || (!current.claimsInput && !catalogType())) return;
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
    var l = el('label', p.label); l.htmlFor = 'bp_' + p.name; box.appendChild(l);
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
    if (v) params[p.name] = v; else if (p.required) throw error('err_param_required', {param: p.name});
  });
  return {id: current.bonds.rule, params: params};
}
$('preset').addEventListener('change', choose);
function forwards(){ return current && (current.kind === 'age' ? current.forwarded : !!forwardTo && (current.kind === 'dcql' || current.kind === 'zkpassport')); }
// The choice before a verification: ask each time what may leave this server, allow it, or never.
function forwardForm(){
  $('forwardBox').hidden = !forwards();
  if (!forwards()) return;
  tell($('forwardHint'), T(current.kind === 'age' ? 'forward_hint_age' : 'forward_hint'));
}
function faceForm(){
  $('zkpFaceBox').hidden = !$('zkpFace').checked;
  $('facePlatform').hidden = !facePlatform;
  $('faceAppsBox').hidden = !$('faceKey').checked;
}
['zkpFace','faceKey'].forEach(function(id){ $(id).addEventListener('change', faceForm); });
// Shows what leaves this server and its risks, and waits for the verifier: o has age, allow and refuse, and the
// problem of the last try. Nothing is sent before the button is pressed.
function ask(o){
  asking = o;
  var hosts = o.age ? [] : forwardTo || [], risks = $('confirmRisks');
  tell($('confirmHosts'), hosts.length ? T('forward_hosts', hosts) : T('forward_hosts_none'));
  tell($('confirmSent'), o.age ? T('forward_sent_age') : T('forward_sent_proofs'));
  risks.textContent = '';
  (o.age ? ['forward_risk_see_age', 'forward_risk_trust_age'] : ['forward_risk_see', 'forward_risk_trust', 'forward_risk_recheck']).forEach(function(k){ risks.appendChild(el('li', T(k))); });
  problem(o.problem);
  waiting(false);
  show('confirm');
}
function problem(p){ tell($('confirmProblem'), p || ''); $('confirmProblem').hidden = !p; }
function waiting(on){ $('confirmAllow').disabled = on; $('confirmRefuse').disabled = on; tell($('confirmState'), on ? T('forward_running') : ''); }
$('confirmAllow').addEventListener('click', function(){ if (asking) { problem(null); waiting(true); asking.allow(); } });
$('confirmRefuse').addEventListener('click', function(){ if (asking) asking.refuse(); });
function standardBody(mode){
  if (catalogType() && !pickedPaths().length && !(current.claimsInput && list($('extraClaims').value).length)) throw error('err_pick_one');
  var dcql;
  try { dcql = JSON.parse($('dcql').value); } catch (e) { throw error('err_dcql'); }
  var accept = Array.prototype.slice.call(document.querySelectorAll('input[name=accept]:checked')).map(function(c){return c.value;});
  if (!accept.length) throw error('err_accept_one');
  return {lang: lang, mode: mode, dcql: dcql, title: current.title, purpose: $('purpose').value, accept: accept, risk: $('risk').value,
    clientIdPrefix: $('prefix').value, responseMode: $('encrypt').checked ? 'direct_post.jwt' : 'direct_post', bondsRule: bondsRule(), requireZk: $('requireZk').checked, forward: $('forward').value};
}
// Ends a session the page no longer waits for (cancelled, replaced by a new attempt, or the page closed), so the
// holder's wallet can no longer answer it and it stops counting against this address's open sessions.
function endSession(ns, s){
  if (!ns || !s || !s.sessionId) return;
  var url = ns + '/sessions/' + s.sessionId + '/cancel?token=' + encodeURIComponent(s.token);
  if (document.visibilityState === 'hidden' && navigator.sendBeacon) { navigator.sendBeacon(url); return; }
  fetch(url, {method:'POST', keepalive:true}).catch(function(){});
}
function endCurrent(){ if (session) endSession(api, session); session = null; keep(); }
// The open session, kept for this tab: a phone may drop the page while the holder's app is in front, and the page
// then goes on where it was. Only the session's id and token are stored, and only until it ends.
function keep(){
  try {
    if (session) sessionStorage.setItem('diw_verify', JSON.stringify({api: api, session: session, preset: current && current.id, followed: followed}));
    else sessionStorage.removeItem('diw_verify');
  } catch (e) { /* storage is off: the page works without it */ }
}
function resume(){
  var kept = null;
  try { kept = JSON.parse(sessionStorage.getItem('diw_verify')); } catch (e) { /* no storage */ }
  if (!kept || !kept.session || session || !$('done').hidden) return;
  if (kept.preset && presets.some(function(p){ return p.id === kept.preset; })) { $('preset').value = kept.preset; choose(); }
  api = kept.api; session = kept.session; followed = kept.followed;
  attempts++;
  opened();
}
// Closing the page ends the request; following a link to the holder's app does not, even where the browser opens it in
// this tab and hides the page.
window.addEventListener('pagehide', function(){ if (!followed) endCurrent(); });
document.addEventListener('visibilitychange', function(){ if (document.visibilityState === 'visible' && session && !$('wait').hidden) poll(); });
// A page restored from the back-forward cache had its session ended on pagehide: back to the request form.
window.addEventListener('pageshow', function(e){
  if (!e.persisted) return;
  if (session) { if (!$('wait').hidden || !$('confirm').hidden) poll(); return; }
  if (dcAttempt) { dcAttempt.abort(); dcAttempt = null; }
  if (!$('wait').hidden || !$('confirm').hidden || !$('dcwait').hidden) {
    attempts++; clearTimeout(timer); progress('');
    var err = $('askError'); tell(err, T('err_left_page')); err.hidden = false; show('ask');
  }
});
function fail(e){ var err = $('askError'); tell(err, T('err_create', e.msg || e.message)); err.hidden = false; show('ask'); }
$('start').addEventListener('click',function(){
  $('askError').hidden = true;
  // An age proof goes from the holder straight to the member, so the question comes before the request.
  if (current.kind === 'age' && current.forwarded) {
    if ($('forward').value === 'never') return fail(error('err_age_forward'));
    if ($('forward').value === 'ask') return ask({age: true, allow: start, refuse: function(){ asking = null; show('ask'); }});
  }
  start();
});
function start(){
  // Each attempt keeps its own API namespace; an answer to an attempt that a newer one or a cancellation replaced is
  // ignored, so it can neither take over the page nor be polled under another API.
  endCurrent();
  var mine = ++attempts, ns, req, listed = catalogType() && !current.dcql;
  followed = false;
  try {
    if (current.kind === 'dcql') { ns = '/api/vp'; req = post(ns + '/sessions', standardBody('link')); }
    else if (current.kind === 'zkpassport') { ns = '/api/zkpassport'; req = post(ns + '/sessions', zkpBody()); }
    else if (current.kind === 'age') { ns = '/api/zkp'; req = post(ns + '/sessions', ageBody()); }
    else {
      ns = '/api/oidvp';
      var body = {lang: lang, kind: current.kind, fields: (listed ? pickedPaths().map(function(p){ return p[0]; }) : []).concat(list($('fields').value)), purpose: $('purpose').value};
      if (listed && !body.fields.length) throw error('err_pick_one');
      if (current.kind === 'twdiw') { body.cardType = $('cardType').value.trim(); body.cardName = $('cardName').value.trim(); }
      req = post(ns + '/sessions', body);
    }
  } catch (e) { return fail(e); }
  req.then(function(j){
    if (mine !== attempts) { endSession(ns, j); return; }
    api = ns; session = j;
    opened();
  }).catch(function(e){ if (mine === attempts) fail(e); });
}
// Shows the open session: its links and QR code, or what it is still waiting for.
function opened(){
  asking = null;
  if (session.links) waitLinks();
  else {
    var age = api === '/api/zkp';
    $('qrTabs').textContent = ''; $('links').textContent = '';
    $('qr').hidden = !age;
    if (age) { $('qr').src = '/verify/age/qr.svg?request=' + encodeURIComponent(session.request); $('links').appendChild(el('p', T('age_scan'), 'hint')); }
    progress(age ? '' : T('zkp_connecting'));
    show('wait');
  }
  $('openTitle').hidden = !session.links;
  keep();
  poll();
}
function ageBody(){
  var age = $('ageMin').value.trim();
  if (!/^[0-9]{1,3}$/.test(age)) throw error('err_age');
  return {credentialSource: $('ageSource').value, minimumAge: parseInt(age, 10), purpose: $('purpose').value, mode: 'server'};
}
function zkpBody(){
  var age = $('zkpAge').value.trim();
  if (age && !/^[0-9]{1,3}$/.test(age)) throw error('err_age');
  var fields = Array.prototype.slice.call(document.querySelectorAll('input[name=zkpField]:checked')).map(function(c){return c.value;});
  var body = {lang: lang, disclose: fields, nationalityIn: list($('zkpNationality').value.toUpperCase()), issuingCountryIn: list($('zkpIssuing').value.toUpperCase()),
    purpose: $('purpose').value, devMode: $('zkpDev').checked, faceMatch: $('zkpFace').checked, strict: $('zkpFace').checked && $('zkpStrict').checked, forward: $('forward').value};
  if (body.faceMatch) {
    body.faceKinds = Array.prototype.slice.call(document.querySelectorAll('input[name=faceKind]:checked')).map(function(c){ return c.value; })
      .filter(function(k){ return facePlatform || k !== 'platform'; });
    if ($('faceKey').checked) {
      body.faceApps = $('faceApps').value.split('\n').map(function(l){ return l.trim(); }).filter(Boolean);
      if (!body.faceApps.length || !body.faceApps.every(function(l){ return /^[A-Za-z][\w.]*[\s=]+([0-9A-Fa-f]{2}:?){32}$/.test(l); })) throw error('err_face_apps');
    }
  }
  if (age) body.minAge = parseInt(age, 10);
  return body;
}
function progress(text){ var p = $('progress'); tell(p, text || ''); p.hidden = !text; }
function waitLinks(){
  var tabs = $('qrTabs'), links = $('links');
  tabs.textContent = ''; links.textContent = '';
  var scannable = session.links.filter(function(l){return l.url.indexOf('intent:') !== 0;});
  scannable.forEach(function(l, i){
    var b = el('button', said(l, 'label'), i === 0 ? '' : 'secondary');
    b.addEventListener('click', function(){ setQr(l.id); });
    tabs.appendChild(b);
  });
  session.links.forEach(function(l){
    var a = el('a', said(l, 'label'), 'button secondary'); a.href = l.url; links.appendChild(a);
    // An app's web link opens beside this page, which goes on waiting for the answer.
    if (l.url.indexOf('https:') === 0) { a.target = '_blank'; a.rel = 'noopener'; }
    a.addEventListener('click', function(){ followed = true; keep(); });
    if (l.note) links.appendChild(el('p', said(l, 'note'), 'hint'));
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
  var mine = session, turn = ++polls;
  countdown();
  fetch(api + '/sessions/' + session.sessionId + '?token=' + encodeURIComponent(session.token) + '&lang=' + lang).then(function(r){
    if (r.status === 404) return {state: 'gone'};
    return r.json();
  }).then(function(j){
    if (session !== mine || turn !== polls) return;
    if (j.expiresAt && j.expiresAt !== session.expiresAt) { session.expiresAt = j.expiresAt; keep(); countdown(); }
    if (j.state === 'gone') return ended(T('session_gone'));
    if (j.state === 'done') return result(j.result || ageVerdict(j));
    if (j.state === 'expired') return ended(T('session_expired'));
    if (j.state === 'confirm') confirmProofs(j); else if (asking) { asking = null; show('wait'); }
    if (j.state === 'received') progress(T('zkp_verifying'));
    if (j.state === 'scanned') progress(T('session_scanned'));
    if (api === '/api/zkpassport') {
      if (j.state === 'failed' || j.state === 'rejected') { var code = j.code || j.state; return ended(T('zkp_ended', M['zkp_fail_' + code] ? T('zkp_fail_' + code) : T('zkp_fail_other', code))); }
      if (j.links && !session.links) { session.links = j.links; $('openTitle').hidden = false; waitLinks(); keep(); }
      progress(M['zkp_' + j.state] ? T('zkp_' + j.state, j.received, j.total) : '');
    }
    timer = setTimeout(poll, 2000);
  }).catch(function(){ if (session === mine && turn === polls) timer = setTimeout(poll, 4000); });
}
function countdown(){
  var left = Math.max(0, Math.round((session.expiresAt - Date.now()) / 1000));
  tell($('countdown'), left > 0 ? T('countdown', Math.floor(left / 60), left % 60) : T('expired'));
}
// The session is over without a result; the page says why where it waited.
function ended(why){ tell($('countdown'), why); progress(''); session = null; asking = null; keep(); show('wait'); }
// zkPassport's proofs have arrived and wait for the verifier's answer; the server holds them until then.
function confirmProofs(j){
  var mine = session, why = j.problem ? said(j, 'problem') : null;
  if (asking && asking.id === mine.sessionId && !asking.sent) return;
  function answer(allow){
    asking.sent = true; waiting(true);
    // Polls under way were asked before this answer; what they say about it no longer counts.
    clearTimeout(timer); polls++;
    var next = function(){ if (session === mine) poll(); };
    post(api + '/sessions/' + mine.sessionId + '/forward?token=' + encodeURIComponent(mine.token), {allow: allow}).then(next, next);
  }
  ask({id: mine.sessionId, problem: why, allow: function(){ answer(true); }, refuse: function(){ answer(false); }});
}
// The verdict on an age proof in the shape result() shows.
function ageVerdict(j){
  var v = j.verdict || {}, host = '';
  try { host = new URL(session.responseUrl).host; } catch (e) { /* not shown */ }
  return {age: v, accepted: !!v.accepted, summaryMsg: v.accepted ? T('age_passed', v.minimumAge || '') : T('age_failed'), by: host === location.host ? '' : host};
}
function ageResult(r, d){
  var info = [];
  if (r.age.reason) info.push({name: T('age_reason'), value: r.age.reason});
  info.push({name: T('proof_checked_by'), value: r.by || T('proof_checked_here')});
  d.appendChild(rows(T('proof_info'), info));
}
$('dcapi').addEventListener('click',function(){
  $('askError').hidden = true;
  var body;
  try { body = standardBody('dcapi'); } catch (e) { return fail(e); }
  endCurrent();
  attempts++; api = '/api/vp'; followed = false;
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
    if (!cred) throw error('err_no_credential');
    var data = typeof cred.data === 'string' ? JSON.parse(cred.data) : cred.data;
    return post('/api/vp/sessions/' + mine.sessionId + '/dcapi?token=' + encodeURIComponent(mine.token) + '&lang=' + lang, {protocol: cred.protocol, data: data});
  }).then(function(j){ if (!attempt.signal.aborted) { mine.done = true; result(j.result); } }).catch(function(e){
    if (attempt.signal.aborted) return;
    // The picker closed or the answer was refused: this attempt is over, so is its session.
    if (mine && !mine.done) endSession('/api/vp', mine);
    if (session === mine) session = null;
    // Creating the session can fail (access code, busy); closing the system picker is a cancellation.
    if (e && (e.name === 'AbortError' || e.name === 'NotAllowedError')) e = error('err_cancelled');
    fail(e);
  }).then(function(){ if (dcAttempt === attempt) dcAttempt = null; });
});
function checksTable(title, list){
  var box = el('div');
  if (!list || !list.length) return box;
  box.appendChild(el('h3', title));
  var t = el('table');
  list.forEach(function(c){
    var tr = el('tr'); tr.appendChild(el('td', CHECKS[c.name] ? T('check_' + CHECKS[c.name]) : c.name));
    var td = el('td'); td.appendChild(el('span', known('status_', c.status), c.status)); if (c.detail) td.appendChild(el('span', c.detail, 'detail'));
    tr.appendChild(td); t.appendChild(tr);
  });
  box.appendChild(t); return box;
}
function standardResult(r, d){
  if (r.protocol) d.appendChild(el('p', T('result_protocol', r.protocol), 'hint'));
  if (r.testEnvironment) d.appendChild(el('p', T('result_test'), 'hint'));
  if (r.forward && r.forward.by) d.appendChild(el('p', T('forward_by', r.forward.by), 'hint'));
  if (r.forward && r.forward.unchecked) d.appendChild(el('p', said(r.forward, 'reason'), 'WARN'));
  d.appendChild(checksTable(T('result_session_checks'), r.sessionChecks));
  (r.credentials || []).forEach(function(c){
    var box = el('div', null, 'cred');
    box.appendChild(el('h3', T('with_detail', c.type, c.format)));
    var tags = el('p');
    tags.appendChild(el('span', T(c.passed ? 'status_PASS' : 'status_FAIL'), 'tag ' + (c.passed ? 'PASS' : 'FAIL')));
    if (c.assurance) tags.appendChild(el('span', known('level_', c.assurance), 'tag'));
    tags.appendChild(el('span', T('result_rule', known('status_', c.rule.status)), 'tag ' + c.rule.status));
    tags.appendChild(el('span', T('result_status', known('finding_', c.status.finding), known('verdict_', c.status.verdict)), 'tag'));
    var issuer = c.issuer.anchor ? T('pair', c.issuer.tier, c.issuer.anchor) : c.issuer.tier;
    tags.appendChild(el('span', T('result_issuer', c.issuer.environment ? T('with_detail', issuer, c.issuer.environment) : issuer), 'tag'));
    box.appendChild(tags);
    if (c.rule.detail) box.appendChild(el('p', c.rule.detail, 'hint'));
    box.appendChild(rows(T('result_disclosed'), c.claims));
    box.appendChild(checksTable(T('result_checks'), c.checks));
    box.appendChild(checksTable(T('result_evidence'), c.evidence));
    d.appendChild(box);
  });
}
function rows(title, list){
  var box = el('div');
  if (!list || !list.length) return box;
  box.appendChild(el('h3', title));
  var t = el('table');
  list.forEach(function(f){ var tr = el('tr'); tr.appendChild(el('td', said(f, 'name'))); tr.appendChild(el('td', said(f, 'value'))); t.appendChild(tr); });
  box.appendChild(t); return box;
}
function zkpResult(r, d){
  var tags = el('p');
  r.unchecked = (r.errors || []).some(function(e){ return e.indexOf('proof_unchecked') === 0; });
  tags.appendChild(el('span', T(r.unchecked ? 'proof_unchecked' : r.verified ? 'proof_valid' : 'proof_invalid'), 'tag ' + (r.unchecked ? 'WARN' : r.verified ? 'PASS' : 'FAIL')));
  if (r.version) tags.appendChild(el('span', T('proof_circuit', r.version), 'tag'));
  if (r.devMode) tags.appendChild(el('span', T('proof_test'), 'tag WARN'));
  if (r.faceMatch) tags.appendChild(el('span', T(r.faceMatch.strict ? 'proof_face_strict' : 'proof_face', r.faceMatch.kind, r.faceMatch.environment), 'tag'));
  d.appendChild(tags);
  d.appendChild(rows(T('result_disclosed'), r.disclosed));
  d.appendChild(rows(T('proof_conditions'), r.conditions));
  var info = [];
  if (r.proofDate) info.push({name: T('proof_date'), value: {time: r.proofDate, date: true}});
  if (r.uniqueIdentifier) info.push({name: r.identifierType ? T('with_detail', T('proof_identifier'), r.identifierType) : T('proof_identifier'), value: r.uniqueIdentifier});
  if (r.csca) {
    var csca = T('proof_csca_value', r.csca.countries || [], r.csca.inPackage, r.csca.anchored);
    info.push({name: T('proof_csca'), value: r.csca.error ? T('with_detail', csca, r.csca.error) : csca});
  }
  if (r.registryAsOf) info.push({name: T('proof_registry'), value: T('proof_registry_value', {time: r.registryAsOf})});
  info.push({name: T('proof_checked_by'), value: r.unchecked ? T('proof_checked_none') : r.checkedBy || T('proof_checked_here')});
  d.appendChild(rows(T('proof_info'), info));
  var bad = (r.errors || []).filter(function(e){ return e.indexOf('proof_unchecked:') !== 0; }), why = (r.errors || []).filter(function(e){ return e.indexOf('proof_unchecked:') === 0; })[0];
  if (why) d.appendChild(el('p', known('forward_', why.split(':')[1]), 'WARN'));
  if (bad.length) { d.appendChild(el('h3', T('proof_errors'))); var u = el('ul'); bad.forEach(function(e){ u.appendChild(el('li', e)); }); d.appendChild(u); }
}
function twdiwResult(r, d){
  var t = el('table');
  (r.fields || []).forEach(function(f){ var tr = el('tr'); tr.appendChild(el('td', said(f, 'name'))); tr.appendChild(el('td', said(f, 'value'))); t.appendChild(tr); });
  d.appendChild(t);
  var n = el('ul'); (r.notesMsg || r.notes || []).forEach(function(s){ n.appendChild(el('li', s)); }); d.appendChild(n);
  var who = [];
  if (r.issuerName) who.push(T('card_issuer', r.issuerName));
  if (r.issuerTier) who.push(T('card_tier', r.issuerTier));
  if (r.issuer) who.push(r.issuer);
  d.appendChild(el('p', who, 'hint'));
}
function result(r){
  clearTimeout(timer);
  var s = session;
  // The answer is in; its zero-knowledge proofs wait for the verifier to agree to forwarding them.
  if (r.forward && r.forward.ask && s && !s.settled) {
    ask({problem: r.forward.unchecked === 'declined' ? null : said(r.forward, 'reason'), refuse: function(){ s.settled = true; result(r); }, allow: function(){ forwardAnswer(s, r); }});
    return;
  }
  asking = null;
  var v = $('verdict'); tell(v, said(r, 'summary')); v.className = 'verdict ' + (r.accepted ? 'ok' : 'bad');
  var d = $('detail'); d.textContent = '';
  if (r.age) ageResult(r, d); else if (r.credentials || r.sessionChecks) standardResult(r, d); else if (r.disclosed) zkpResult(r, d); else twdiwResult(r, d);
  if (r.forward && r.forward.ask && s) {
    var again = el('button', T('forward_again'), 'secondary');
    again.addEventListener('click', function(){ session = s; s.settled = false; result(r); });
    d.appendChild(again);
  }
  last = session && r.browserProofs > 0 && zkWeb ? {api: api, id: session.sessionId, token: session.token, count: r.browserProofs, unchecked: r.unchecked, by: r.checkedBy || (r.forward && r.forward.by)} : null;
  resultLang = r.language || '';
  languageHint();
  zkReset();
  session = null; keep(); show('done');
}
// Has the answer checked again with its proofs verified by a member; the page then shows the new result, or asks again
// when no member answered.
function forwardAnswer(s, r){
  post('/api/vp/sessions/' + s.sessionId + '/forward?token=' + encodeURIComponent(s.token) + '&lang=' + lang, {allow: true}).then(function(j){
    if (session === s) result(j.result);
  }).catch(function(e){
    if (session !== s) return;
    waiting(false); problem(T('forward_error', e.msg || e.message));
  });
}
// Core words the checks when the holder presents; after a switch the page says which language they are in.
function languageHint(){
  var p = $('resultLang'); p.hidden = !resultLang || resultLang === lang;
  if (!p.hidden) tell(p, T('result_language', document.querySelector('#lang option[value="' + resultLang + '"]').textContent));
}
function zkReset(){
  zkWorkers.forEach(function(w){ w.terminate(); }); zkWorkers = [];
  $('zkBox').hidden = !last;
  $('zkRun').disabled = false;
  tell($('zkSummary'), !last ? '' : last.by ? T('zk_ready_by', last.count, last.by) : T(last.unchecked ? 'zk_ready_unchecked' : 'zk_ready', last.count));
  $('zkSummary').className = '';
  $('zkTable').textContent = '';
  tell($('zkReleases'), zkReleases.length ? T('zk_releases', zkReleases.map(function(r){ return T('with_detail', r.npm + ' ' + r.version, 'aztec-packages ' + r.tag); })) : '');
}
$('zkRun').addEventListener('click', function(){
  if (!last) return;
  var run = last;
  $('zkRun').disabled = true;
  tell($('zkSummary'), T('zk_downloading'));
  fetch(run.api + '/sessions/' + run.id + '/proofs?token=' + encodeURIComponent(run.token)).then(function(r){
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).then(function(j){
    var proofs = j.proofs || [], t = $('zkTable'), cells = [], done = 0, passed = 0, groups = {};
    if (!proofs.length) throw error('zk_none');
    proofs.forEach(function(p, i){
      var tr = el('tr'), state = el('td', T('zk_waiting'));
      tr.appendChild(el('td', p.label)); tr.appendChild(state); t.appendChild(tr); cells.push(state);
      (groups[p.backend] = groups[p.backend] || []).push(i);
    });
    tell($('zkSummary'), T('zk_running', proofs.length));
    function finish(){
      if (done < proofs.length) return;
      var ok = passed === proofs.length;
      tell($('zkSummary'), ok ? T(run.unchecked ? 'zk_all_ok_unchecked' : 'zk_all_ok', proofs.length) : T('zk_some_bad', proofs.length - passed));
      $('zkSummary').className = ok ? 'PASS' : 'FAIL';
    }
    Object.keys(groups).forEach(function(backend){
      var dir = ZK_DIRS[backend], idx = groups[backend];
      var failAll = function(msg){ idx.forEach(function(i){ if (cells[i].dataset.done) return; cells[i].dataset.done = '1'; tell(cells[i], T('zk_cannot', msg)); cells[i].className = 'FAIL'; done++; }); finish(); };
      if (!dir) return failAll(T('zk_version', backend));
      var w;
      try { w = new Worker('/verify/zk/' + dir + '/verifier.js'); } catch (e) { return failAll(e.message); }
      zkWorkers.push(w);
      idx.forEach(function(i){ tell(cells[i], T('zk_checking')); });
      w.onmessage = function(ev){
        var m = ev.data;
        if (m.type === 'result') {
          var c = cells[idx[m.index]];
          c.dataset.done = '1';
          tell(c, m.verified ? T('zk_ok', m.ms, String(m.vkSha256 || '').slice(0, 16)) : m.error ? T('pair', T('zk_bad'), m.error) : T('zk_bad'));
          c.className = m.verified ? 'PASS' : 'FAIL';
          done++; if (m.verified) passed++;
          finish();
        } else if (m.type === 'error') { failAll(m.message); w.terminate(); }
        else if (m.type === 'done') w.terminate();
      };
      w.onerror = function(e){ failAll(e.message || T('zk_no_wasm')); };
      w.postMessage({proofs: idx.map(function(i){ return proofs[i]; })});
    });
  }).catch(function(e){ tell($('zkSummary'), T('zk_failed', e.msg || e.message)); $('zkSummary').className = 'FAIL'; $('zkRun').disabled = false; });
});
$('cancel').addEventListener('click',function(){
  endCurrent();
  attempts++; clearTimeout(timer); progress(''); show('ask');
});
$('dcCancel').addEventListener('click',function(){ if (dcAttempt) { dcAttempt.abort(); dcAttempt = null; } endCurrent(); show('ask'); });
$('again').addEventListener('click',function(){ last = null; zkReset(); show('ask'); });
function presetData(tag){ return fetch('/api/vp/presets?lang=' + tag).then(function(r){ if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }); }
function loadPresets(j){
  standard = j.standard;
  catalog = {};
  (j.catalog || []).forEach(function(t){ catalog[t.id] = t; });
  zkWeb = !!j.zkWeb; zkReleases = j.zkWebReleases || [];
  forwardTo = j.forward ? j.forward.hosts : null; facePlatform = !!j.zkPassportPlatform;
  faceForm();
  presets = j.presets.filter(function(p){ return standard || p.kind !== 'dcql'; });
  var sel = $('preset'), chosen = sel.value, groups = {};
  sel.textContent = '';
  presets.forEach(function(p){
    if (!groups[p.group]) { groups[p.group] = el('optgroup'); groups[p.group].label = p.group; sel.appendChild(groups[p.group]); }
    var o = el('option', p.title); o.value = p.id; groups[p.group].appendChild(o);
  });
  if (chosen) sel.value = chosen;
}
// Shows the page in another language in place: the form, an open request and a shown result stay as they are.
function switchTo(tag){
  var mine = ++switches;
  Promise.all([fetch('/verify/i18n/' + tag + '.json').then(function(r){ if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }), presetData(tag)]).then(function(r){
    if (mine !== switches) return;
    var purpose = $('purpose'), untouched = purpose.value === M.purpose_default;
    M = r[0]; lang = tag;
    document.documentElement.lang = tag;
    $('lang').value = tag;
    Array.prototype.forEach.call(document.querySelectorAll('[data-t]'), function(e){ e.textContent = M[e.getAttribute('data-t')]; });
    ['placeholder', 'alt', 'aria-label'].forEach(function(name){
      Array.prototype.forEach.call(document.querySelectorAll('[data-t-' + name + ']'), function(e){ e.setAttribute(name, M[e.getAttribute('data-t-' + name)]); });
    });
    if (untouched) purpose.value = M.purpose_default;
    var picked = pickedPaths().map(pathKey);
    loadPresets(r[1]);
    // A switch that finishes before the page's first preset list fills the form for the first time.
    if (!current) choose(); else {
      current = selected();
      $('presetDetail').textContent = current.detail;
      pickForm(picked);
      forwardForm();
      if (current.bonds) current.bonds.params.forEach(function(p){
        document.querySelector('label[for=bp_' + p.name + ']').textContent = p.label; $('bp_' + p.name).placeholder = p.placeholder;
      });
    }
    Array.prototype.forEach.call(document.querySelectorAll('[data-m]'), function(e){ e.textContent = word(e.msg); });
    languageHint();
    $('privacy').href = '/verify/privacy?lang=' + tag;
    history.replaceState(history.state, '', '/verify?lang=' + tag);
    document.cookie = 'diw_verify_lang=' + tag + '; Path=/verify; Max-Age=31536000; SameSite=Lax' + (location.protocol === 'https:' ? '; Secure' : '');
  }).catch(function(){ if (mine === switches) $('lang').value = lang; });
}
$('lang').addEventListener('change', function(){ switchTo($('lang').value); });
$('lang').value = lang;
var first = switches;
presetData(lang).then(function(j){ if (first === switches || !presets.length) { loadPresets(j); choose(); } resume(); });
})();
"""

    fun privacy(language: String): String = fill("""<!doctype html>
<html lang="$language"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title data-t="privacy"></title><style>$STYLE</style></head><body><main>
<nav class="lang" data-t-aria-label="language">${VerifierText.languages.joinToString("") { if (it == language) """<b lang="$it">${selfName(it)}</b>""" else """<a href="/verify/privacy?lang=$it" lang="$it" hreflang="$it">${selfName(it)}</a>""" }}</nav>
<h1 data-t="privacy"></h1>
<section>
<ul>
${(1..9).joinToString("\n") { """<li data-t="privacy_$it"></li>""" }}
</ul>
<p><a href="/verify?lang=$language" data-t="privacy_back"></a></p>
</section></main></body></html>""", language)
}
