package diw.server

/**
 * Every setting the server reads, in one list: the parser, `diw-server config-template` (which writes
 * deploy/server.conf.example) and the deployment files are all checked against it, so a manual install and every
 * image accept exactly the same settings.
 */
data class ConfigKey(
    val name: String,
    /** The default as written in the template; null when there is none. */
    val default: String?,
    val help: String,
    /** Never printed, never part of the settings digest. */
    val secret: Boolean = false,
    /** Where and how the process listens; differs between platforms by design and is left out of the digest. */
    val deployment: Boolean = false,
    /** Written uncommented in the template. */
    val required: Boolean = false,
    /** The template's example value when it differs from the default. */
    val example: String? = null,
) {
    val env: String get() = "DIW_" + name.uppercase()

    /** The value on the template's line. */
    val placeholder: String get() = example ?: default ?: ""
}

object ConfigKeys {
    val groups: List<Pair<String, List<ConfigKey>>> = listOf(
        "General" to listOf(
            ConfigKey("public_url", null, "Address wallets use, e.g. https://diw.example.org; session links, relay and web verifier URLs are built from it.", required = true, example = "https://diw.example.org"),
            ConfigKey("features", "relay", "Enabled features, comma separated: relay, zktls, bonds-age, verifier, twfido, federation, oprf, play-integrity, zkpassport, zkpdf, oid4vp."),
            ConfigKey("acme_email", null, "Contact address for the certificate authority; read by the bundled Caddy configuration, not by the server.", example = "admin@example.org"),
        ),
        "Deployment (platform defaults apply when unset)" to listOf(
            ConfigKey("listen_host", "127.0.0.1", "Address to listen on; containers default to 0.0.0.0.", deployment = true),
            ConfigKey("listen_port", "8080", "Port to listen on; PORT is used when this is unset (Cloud Run).", deployment = true),
            ConfigKey("data_dir", "/var/lib/diw-server", "Data directory: native library, keys, template cache.", deployment = true),
            ConfigKey("trust_forwarded", null, "Take the client address from X-Forwarded-For; defaults to true on loopback and behind the platform's own proxy.", deployment = true),
            ConfigKey("native_library", null, "A diw_zk library file built or downloaded for this host, loaded instead of the bundled ones (diw-server native-check shows which one runs and why others do not).", deployment = true),
            ConfigKey("config_upgrade", "auto", "auto: at start, rewrite a settings file from an earlier version in this version's layout, keeping its values and comments (a dated .bak copy stays beside it); off: leave it and only log that it is out of date.", deployment = true),
        ),
        "Relay" to listOf(
            ConfigKey("relay_max_rooms", "64", "Rooms at once."),
            ConfigKey("relay_lifetime_minutes", "15", "Lifetime of one room."),
            ConfigKey("relay_max_mb", "256", "Traffic of one room, both ways."),
            ConfigKey("relay_max_frame_kb", "128", "Largest frame."),
            ConfigKey("relay_per_address", "8", "Connections from one client address."),
        ),
        "zkTLS verifier host (features=zktls)" to listOf(
            ConfigKey("zktls_token_sha256", null, "SHA-256 of the access tokens, comma separated (diw-server hash-token prints one); required with zktls.", example = "<64 hex>"),
            ConfigKey("zktls_max_sessions", "16", "Sessions at once."),
            ConfigKey("zktls_per_address", "4", "Sessions from one client address."),
            ConfigKey("zktls_concurrent", "1", "Verifications running at once."),
            ConfigKey("zktls_templates_file", null, "Local signed template pack instead of the project's release (still checked against the pinned key)."),
            ConfigKey("zktls_template_keys_file", null, "PEM public keys also accepted for template packs (a private pack); wallets still take pages only from their own pack outside the test environment."),
            ConfigKey("zktls_extra_roots_file", null, "PEM file of extra server roots accepted for proved pages (an intranet or test host)."),
        ),
        "Keys (zktls signing key; signing_generate also covers the federation key)" to listOf(
            ConfigKey("signing_key_file", null, "PEM file with the signing key and its chain; defaults to data_dir/signing.pem."),
            ConfigKey("signing_key_pem", null, "The same PEM inline, \\n for line breaks (a platform secret); wins over the file.", secret = true),
            ConfigKey("signing_generate", "true", "Make missing keys on the first start; set false where the disk is not kept."),
        ),
        "Web verifier (features=verifier)" to listOf(
            ConfigKey("verifier_name", "DIW 網頁查驗", "Name on the holder's consent screen."),
            ConfigKey("verifier_access_token", null, "Access code the page asks for (at least 8 characters); unset lets anyone use it.", secret = true),
            ConfigKey("verifier_key_dir", null, "Directory of the verifier key; defaults to data_dir/verifier."),
            ConfigKey("verifier_key_pem", null, "The verifier key PEM inline (a platform secret); wins over the directory.", secret = true),
            ConfigKey("verifier_x509_pem", null, "The standard (OpenID4VP 1.0, DC API) verifier's key and certificate chain inline (a platform secret, from diw-server keygen <file> <public_url>, the same form as signing_key_pem); defaults to the zkTLS signing key when zktls is on (the root a wallet already trusts), else verifier_key_dir/x509.pem, made on first start (a new key each start when signing_generate is false), whose root /info then offers.", secret = true),
            ConfigKey("verifier_anchors_file", null, "PEM file of extra issuer roots (IACA, issuer CA) the standard verifier trusts, e.g. a test PID issuer."),
            ConfigKey("verifier_zk", "false", "Verify zkPDF proofs and zkPassport answers here with the native library (UltraHonk; installs the small zkPDF verification keys on first start) and let the page check them again in the browser (WebAssembly)."),
            ConfigKey("verifier_max_sessions", "64", "Verifications at once."),
            ConfigKey("verifier_per_address", "8", "Verifications from one client address."),
        ),
        "Bonds age host (features=bonds-age)" to listOf(
            ConfigKey("bonds_age_max_sessions", "64", "Requests at once."),
            ConfigKey("bonds_age_per_address", "8", "Requests from one client address."),
            ConfigKey("bonds_age_verify", "false", "Verify proofs here (needs OpenAC and about 2 GB of memory); otherwise relay only."),
        ),
        "Mobile citizen certificate signing (features=twfido)" to listOf(
            ConfigKey("twfido_environment", "production", "production or uat; both need an SP account from the Ministry of the Interior."),
            ConfigKey("twfido_service_id", null, "SP service ID; required with twfido."),
            ConfigKey("twfido_aes_key", null, "SP AES key, base64 of 32 bytes; required with twfido.", secret = true),
            ConfigKey("twfido_token_sha256", null, "SHA-256 of the signing access tokens; defaults to zktls_token_sha256."),
            ConfigKey("twfido_max_sessions", "16", "Requests at once."),
            ConfigKey("twfido_per_address", "4", "Requests from one client address."),
            ConfigKey("twfido_per_id", "2", "Requests for one ID number (counted by hash)."),
        ),
        "OpenID Federation (features=federation)" to listOf(
            ConfigKey("federation_entity_id", null, "Entity Identifier; defaults to public_url."),
            ConfigKey("federation_authority_hints", null, "Superior entities (intermediates or Trust Anchors), comma separated."),
            ConfigKey("federation_trust_anchor_hints", null, "Trust Anchors this server trusts (trust_anchor_hints), comma separated; only with federation_authority_hints."),
            ConfigKey("federation_trust_marks", null, "Trust Mark JWTs issued to this server, comma separated."),
            ConfigKey(
                "federation_trust_mark_sources", null,
                "Trust Marks this server fetches for itself from their issuers and renews, as pairs of the issuer's Entity Identifier and the Trust Mark type separated by a space, comma separated.",
            ),
            ConfigKey("federation_organization_name", null, "organization_name in the federation_entity metadata; defaults to verifier_name."),
            ConfigKey("federation_key_file", null, "PEM file of the federation entity key; defaults to data_dir/federation.pem."),
            ConfigKey("federation_key_pem", null, "The federation key PEM inline (a platform secret); wins over the file.", secret = true),
            ConfigKey(
                "federation_additional_key_file", null,
                "PEM file of further federation keys, published beside the signing key but not signing: the next key before you replace the key, the previous one after.",
            ),
            ConfigKey("federation_additional_key_pem", null, "Those keys inline (a platform secret), beside the file's.", secret = true),
            ConfigKey("federation_subordinates_file", null, "JSON file of subordinate entities; makes this server an intermediate or Trust Anchor (fetch and list endpoints)."),
            ConfigKey("federation_lifetime_hours", "24", "Validity of the statements this server signs."),
            ConfigKey(
                "federation_trust_marks_file", null,
                "JSON file of the Trust Marks this server issues and, for a Trust Anchor, their other issuers and owners (docs/configuration.md 5.3); serves the Trust Mark, status and list endpoints.",
            ),
            ConfigKey("federation_historical_keys_file", null, "JSON file of keys this server no longer signs with (diw-server federation-retire prints an entry); serves the historical keys endpoint."),
            ConfigKey(
                "federation_anchors_file", null,
                "JSON file of Trust Anchors (diw-server federation-enroll prints an entry) for federation_resolve, federation_trust_chain and clients that are not subordinates; a server without superiors is one of its own.",
            ),
            ConfigKey("federation_trust_chain", "false", "true: requests of the web verifier signed as openid_federation, and resolve responses, carry this server's Trust Chain, so a wallet need not fetch it."),
            ConfigKey("federation_resolve", "false", "true: serves the resolve endpoint, where anyone may have an entity resolved to this server or an anchor of federation_anchors_file."),
            ConfigKey("federation_resolve_per_address", "60", "Entities resolved for one client address per hour; repeated questions within a few minutes do not count."),
            ConfigKey("federation_resolve_total", "1000", "Entities resolved in all per hour."),
            ConfigKey(
                "federation_client_auth", null,
                "Federation endpoints where clients may authenticate (private_key_jwt): fetch, list, resolve, trust_mark, trust_mark_status, trust_mark_list, historical_keys.",
            ),
            ConfigKey(
                "federation_client_auth_required", null,
                "Those where clients must. Wallets do not authenticate: with fetch here, none can verify a Trust Chain through this server, and with trust_mark_status none can check its Trust Marks.",
            ),
            ConfigKey(
                "federation_forward", null,
                "Features wallets use here that other federation members answer (play-integrity, oprf, zkpassport, bonds-age, zk-verify): subordinates that share them (the least busy first), then the superiors. A feature also enabled here is answered as federation_forward_order says. zk-verify lets the web verifier (verifier_zk) have zero-knowledge proofs verified by a member when this server's native library has no Barretenberg; the page asks its user first.",
            ),
            ConfigKey("federation_forward_anchors", null, "Superiors tried in order for forwarded requests, comma separated; defaults to federation_authority_hints. List fallbacks after the main anchor."),
            ConfigKey(
                "federation_share", null,
                "Features answered for other federation members (subordinates and superiors), here or through another member that shares them: play-integrity, oprf, zkpassport, bonds-age, zk-verify (verifying UltraHonk proofs; needs a native library with Barretenberg here).",
            ),
            ConfigKey(
                "federation_forward_order", "local",
                "local: a feature enabled here is answered here, and members answer only what this server lacks, fails at or has no room for. federation: Play Integrity and OPRF requests are shared among members first, the least busy one first (a superior may assign one back, answered here without relaying), and answered here when no member answers. zkPassport jobs and Bonds age sessions of a feature enabled here go to members only while this server is full.",
            ),
        ),
        "Project OPRF for zkPassport salted identifiers (features=oprf)" to listOf(
            ConfigKey("oprf_key", null, "OPRF key, a BabyJubJub scalar (diw-server oprf-keygen prints one); required with oprf.", secret = true),
            ConfigKey("oprf_key_id", "1", "Id published with the public key; change it when the key is rotated."),
            ConfigKey("oprf_token_sha256", null, "SHA-256 of the evaluation access tokens; defaults to zktls_token_sha256."),
            ConfigKey("oprf_per_address", "20", "Evaluations from one client address per hour."),
            ConfigKey("oprf_total", "2000", "Evaluations in all per hour."),
        ),
        "Play Integrity for zkPassport's Android FaceMatch circuits (features=play-integrity)" to listOf(
            ConfigKey("play_integrity_cloud_project", null, "Google Cloud project number linked to the app in Play Console; required with play-integrity.", secret = true),
            ConfigKey("play_integrity_decryption_key", null, "Response decryption key from Play Console (base64); required with play-integrity.", secret = true),
            ConfigKey("play_integrity_verification_key", null, "Response verification key from Play Console (base64); required with play-integrity.", secret = true),
            ConfigKey("play_integrity_package", "diw.wallet.app", "Package name of the app the tokens are for."),
            ConfigKey("play_integrity_token_sha256", null, "SHA-256 of the tokens that may use Play Integrity; defaults to zktls_token_sha256."),
            ConfigKey(
                "play_integrity_public", "false",
                "Let any wallet use Play Integrity without an access token, for tokens of play_integrity_package only and within the limits below. Anyone who asks then learns the Cloud project number; the keys stay private.",
            ),
            ConfigKey(
                "play_integrity_upstream", null,
                "Another server whose Play Integrity is public (play_integrity_public): wallets use Play Integrity here and this server passes their requests on, without keys of its own and without joining a federation. This server's token or play_integrity_public and the limits below still apply; the other server counts all of them under this server's address. Not with the play-integrity feature.",
            ),
            ConfigKey("play_integrity_per_address", "20", "Tokens decoded for one client address per hour."),
            ConfigKey("play_integrity_total", "2000", "Tokens decoded in all per hour."),
        ),
        "OpenID4VP mailbox for phone verifiers (features=oid4vp)" to listOf(
            ConfigKey("oid4vp_token_sha256", null, "SHA-256 of the tokens that may open mailbox sessions; defaults to zktls_token_sha256."),
            ConfigKey("oid4vp_max_sessions", "64", "Sessions kept at once (each lives at most 10 minutes)."),
            ConfigKey("oid4vp_per_address", "8", "Sessions one client address may keep open."),
            ConfigKey("oid4vp_max_stored_mb", "32", "Megabytes of request objects and encrypted responses kept in memory in all."),
        ),
        "Own zkPassport prover (features=zkpassport)" to listOf(
            ConfigKey("zkpassport_token_sha256", null, "SHA-256 of the owner's tokens that may send passport data for proving; required with zkpassport and never one of zktls_token_sha256."),
            ConfigKey("zkpassport_queue", "2", "Jobs that may wait behind the one being proved."),
            ConfigKey("zkpassport_rpc", null, "Ethereum mainnet node for zkPassport's registries; defaults to the wallet's public node."),
            ConfigKey("zkpassport_sepolia_rpc", null, "Ethereum Sepolia node for test requests; defaults to the wallet's public node."),
        ),
        "Own zkPDF prover (features=zkpdf)" to listOf(
            ConfigKey("zkpdf_token_sha256", null, "SHA-256 of the owner's tokens that may send PDF pages for proving; defaults to zkpassport_token_sha256 (the wallet has one address and token for both provers) and is never one of zktls_token_sha256."),
        ),
    )

    val all: List<ConfigKey> = groups.flatMap { it.second }
    val names: Set<String> = all.map { it.name }.toSet()
    fun get(name: String): ConfigKey? = all.firstOrNull { it.name == name }

    /**
     * Old key names, still read and moved to the new name by [ConfigUpgrade]. When a key is renamed, add the old name
     * here instead of breaking files written for earlier versions.
     */
    val renamed: Map<String, String> = emptyMap()

    /** First words of the template; [ConfigUpgrade] recognises a file in the template's layout by them. */
    const val TITLE = "DIW wallet server settings"
    /** Heading of the lines [ConfigUpgrade] keeps from an earlier file although this version does not read them. */
    const val KEPT_TITLE = "Not read by this version (kept from the earlier file; delete what is no longer needed)"

    /**
     * The settings file every deployment uses. Lines are DIW_<KEY>=value, so the same file is a systemd
     * EnvironmentFile, a compose env_file, a mounted /etc/diw-server/server.conf and a Cloudflare secret.
     */
    fun template(): String = render(emptyList()) { null }

    /**
     * The template's layout with a file's own lines: [own] gives a key's lines (the user's comments above its
     * description, then its setting lines) or null for the template's line, and [kept] goes last under [KEPT_TITLE].
     */
    fun render(kept: List<String>, own: (ConfigKey) -> KeyLines?): String = buildString {
        appendLine("# $TITLE: one file for every deployment (generated by diw-server config-template).")
        appendLine("# - Without containers: /etc/diw-server/server.conf, or the systemd unit's EnvironmentFile.")
        appendLine("# - compose.yaml: ./server.conf, read as env_file by the server and Caddy.")
        appendLine("# - Cloud Run: the Secret Manager secret diw-server-conf, mounted at /etc/diw-server/server.conf.")
        appendLine("# - Cloudflare Containers: the Worker secret SERVER_CONF (wrangler secret put SERVER_CONF < server.conf).")
        appendLine("# Each line is DIW_<KEY>=value without quotes (lower-case key=value is read too). An environment variable of")
        appendLine("# the same name overrides the file. Unknown keys stop the start. Keep this file mode 0600 when it holds secrets.")
        appendLine("# After a server upgrade, diw-server config-upgrade (or the start itself, see config_upgrade) rewrites an older")
        appendLine("# file in this layout: values and your own comments stay, new settings appear commented out.")
        for ((title, keys) in groups) {
            appendLine()
            appendLine("# --- $title ---")
            for (k in keys) {
                val lines = own(k)
                lines?.notes?.forEach { appendLine(it) }
                appendLine(ConfigUpgrade.description(k))
                if (lines == null) appendLine((if (k.required) "" else "# ") + "${k.env}=${k.placeholder}") else lines.settings.forEach { appendLine(it) }
            }
        }
        if (kept.isNotEmpty()) {
            appendLine()
            appendLine("# --- $KEPT_TITLE ---")
            kept.forEach { appendLine(it) }
        }
    }
}
