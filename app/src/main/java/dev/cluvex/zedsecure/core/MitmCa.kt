package dev.cluvex.zedsecure.core

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
import dev.cluvex.zedsecure.domain.config.PersonalCaKind
import java.io.ByteArrayInputStream
import java.io.File
import java.net.InetAddress
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERIA5String
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.DERUTCTime

/**
 * The user's own personal CAs — one separate pair per
 * [PersonalCaKind], in separate storage dirs, so generating or
 * replacing one never overwrites the other:
 *  - MITM: mycert.crt/mycert.key in filesDir/assets, the directory
 *    XrayController hands the core as its asset dir, because the
 *    MITM-DomainFronting configs reference the bare filenames.
 *  - MHR: mhr-ca.crt/mhr-ca.key in filesDir/mhr-ca, signing the
 *    per-host leaves the Apps Script fetch relay terminates TLS
 *    with. Never in the asset dir, never config-referenced.
 *
 * Each cert must be installed as its own Android user CA. The
 * private keys never leave the app files dir except through an
 * explicit user export; the UI shares/saves only the .crt.
 */
object MitmCa {
    private const val TAG = "MitmCa"

    data class State(
        val present: Boolean,
        val subject: String = "",
        val notAfterMs: Long = 0,
        val fingerprintSha256: String = "",
        /** User-CA-store presence by fingerprint; null = unknown/no cert. */
        val installed: Boolean? = null,
    )

    class Material(val cert: X509Certificate, val key: PrivateKey, val certPem: String, val keyPem: String)

    private val leafContexts = ConcurrentHashMap<String, SSLContext>()

    // Serializes CA pair creation/replacement and leaf-context
    // creation: several paired apps (or main + lane MHR) hitting
    // a missing CA at once must generate ONE pair, not race two
    // generations through the same files and leave a cert/key
    // mismatch every app then rejects.
    private val caLock = Any()

    fun assetDir(context: Context): File = File(context.filesDir, "assets").apply { mkdirs() }

    /** Storage dir of one kind's pair (assets for MITM, mhr-ca for MHR). */
    fun caDir(context: Context, kind: PersonalCaKind): File =
        File(context.filesDir, kind.dirName).apply { mkdirs() }

    fun certFile(context: Context, kind: PersonalCaKind = PersonalCaKind.MITM): File =
        File(caDir(context, kind), kind.certFile)

    fun keyFile(context: Context, kind: PersonalCaKind = PersonalCaKind.MITM): File =
        File(caDir(context, kind), kind.keyFile)

    /**
     * Migrate a pair saved under the previous file names
     * ([MitmDomainFronting.LEGACY_CERT_FILE] /
     * [MitmDomainFronting.LEGACY_KEY_FILE]) to the canonical
     * mycert.crt/mycert.key: same CA bytes, so the Android user-CA
     * trust already installed for it keeps working. Per file, only
     * when the canonical file is missing — an existing mycert.*
     * always wins. The previous-name file is removed once the
     * canonical one is in place (copied, or already present), so
     * mycert.* is the only pair left in the asset dir and a stale
     * previous pair can never resurface.
     */
    // MITM pair only: the legacy names predate the MHR pair.
    private fun migrateLegacy(context: Context) {
        val dir = assetDir(context)
        val pairs = listOf(
            File(dir, MitmDomainFronting.LEGACY_CERT_FILE) to certFile(context),
            File(dir, MitmDomainFronting.LEGACY_KEY_FILE) to keyFile(context),
        )
        for ((old, canonical) in pairs) {
            runCatching {
                if (!old.isFile) return@runCatching
                if (!canonical.isFile) {
                    old.copyTo(canonical, overwrite = false)
                    Log.i(TAG, "migrated ${old.name} -> ${canonical.name} (same CA, trust kept)")
                }
                if (canonical.isFile) old.delete()
            }.onFailure { Log.w(TAG, "CA rename migration failed for ${old.name}: ${it.message}") }
        }
    }

    fun state(context: Context, kind: PersonalCaKind = PersonalCaKind.MITM): State {
        val material = load(context, kind) ?: return State(present = false)
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(material.cert.encoded)
        return State(
            present = true,
            subject = material.cert.subjectX500Principal.name,
            notAfterMs = material.cert.notAfter.time,
            fingerprintSha256 = digest.joinToString(":") { "%02X".format(it) },
            installed = isInstalledInUserStore(material.cert),
        )
    }

    /**
     * Best-effort: is this exact cert (fingerprint/encoded match) in
     * the Android user CA store? Reads the "AndroidCAStore" keystore,
     * whose aliases are prefixed "user:" / "system:" — only a user:
     * match counts when that scheme is present (a system match would
     * not be our install). Falls back to the default trust manager's
     * accepted issuers only when AndroidCAStore is unreadable.
     * Returns null when neither source can be read (unknown, not
     * "not installed"). Limits: KeyChain has no public API to list
     * user CAs (getCertificateChain needs a granted alias), and some
     * OEM builds may hide user certs from AndroidCAStore — then this
     * can report false for an installed CA; the fingerprint shown in
     * the UI lets the user compare in Settings > Trusted credentials.
     */
    fun isInstalledInUserStore(cert: X509Certificate): Boolean? {
        val target = cert.encoded
        val fromStore = runCatching {
            val store = KeyStore.getInstance("AndroidCAStore").apply { load(null, null) }
            val aliases = store.aliases().toList()
            val userAliases = aliases.filter { it.startsWith("user:") }
            val candidates = if (userAliases.isNotEmpty() || aliases.any { it.startsWith("system:") }) {
                userAliases
            } else {
                aliases
            }
            candidates.any { alias ->
                runCatching { store.getCertificate(alias)?.encoded?.contentEquals(target) == true }
                    .getOrDefault(false)
            }
        }.getOrNull()
        if (fromStore != null) return fromStore
        return runCatching {
            val tmf = javax.net.ssl.TrustManagerFactory.getInstance(
                javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm(),
            ).apply { init(null as KeyStore?) }
            tmf.trustManagers.filterIsInstance<javax.net.ssl.X509TrustManager>()
                .any { tm -> tm.acceptedIssuers.any { it.encoded.contentEquals(target) } }
        }.getOrNull()
    }

    /** Existing pair, or null when missing/unreadable. Never regenerates. */
    fun load(context: Context, kind: PersonalCaKind = PersonalCaKind.MITM): Material? {
        if (kind == PersonalCaKind.MITM) migrateLegacy(context)
        val crt = certFile(context, kind)
        val key = keyFile(context, kind)
        if (!crt.isFile || !key.isFile) return null
        return runCatching {
            val certPem = crt.readText()
            val keyPem = key.readText()
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certPem.encodeToByteArray())) as X509Certificate
            Material(cert, parsePrivateKey(keyPem), certPem, keyPem)
        }.onFailure { Log.w(TAG, "stored ${kind.certFile} pair unreadable: ${it.message}") }.getOrNull()
    }

    /**
     * Generates a fresh RSA-2048 CA (CA:TRUE, keyCertSign) and writes
     * that kind's pair in its own dir (mycert.* or mhr-ca.*), never
     * touching the other kind. Refuses to overwrite an existing pair
     * unless [force] — replacing the CA silently breaks every browser
     * that trusted the old one.
     */
    fun generate(
        context: Context,
        force: Boolean = false,
        kind: PersonalCaKind = PersonalCaKind.MITM,
    ): Result<State> = synchronized(caLock) { generateLocked(context, force, kind) }

    private fun generateLocked(
        context: Context,
        force: Boolean,
        kind: PersonalCaKind,
    ): Result<State> = runCatching {
        if (!force && load(context, kind) != null) return@runCatching state(context, kind)
        val random = SecureRandom()
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, random) }.generateKeyPair()
        val suffix = "%04x".format(random.nextInt(0x10000))
        val now = System.currentTimeMillis()
        val cert = buildCertificate(
            issuerNameDer = null,
            subjectCn = "ZedSecure ${kind.subjectLabel} CA $suffix",
            subjectOrg = "ZedSecure",
            subjectPublic = pair.public,
            issuerKey = pair.private,
            notBefore = Date(now - 60_000),
            notAfter = Date(now + 10L * 365 * 24 * 3600 * 1000),
            isCa = true,
            sanHost = null,
            authorityKeyId = null,
        )
        val certPem = pem("CERTIFICATE", cert.encoded)
        val keyPem = pem("PRIVATE KEY", pair.private.encoded)
        writeAtomically(certFile(context, kind), certPem)
        writeAtomically(keyFile(context, kind), keyPem)
        if (kind == PersonalCaKind.MITM) migrateLegacy(context)
        clearLeafContexts(kind)
        Log.i(TAG, "generated personal ${kind.subjectLabel} CA ${cert.subjectX500Principal.name} (${kind.certFile})")
        state(context, kind)
    }

    /**
     * Import one CA file (registry/PattNG flow): a .crt/.cer/.pem
     * certificate or .key private key, auto-saved as that kind's
     * canonical pair file (mycert.* in assets, mhr-ca.* in mhr-ca).
     * Content wins over the file name.
     * Returns the canonical name, or null when unusable.
     */
    fun importFile(
        context: Context,
        name: String,
        bytes: ByteArray,
        kind: PersonalCaKind = PersonalCaKind.MITM,
    ): String? = synchronized(caLock) { importFileLocked(context, name, bytes, kind) }

    private fun importFileLocked(
        context: Context,
        name: String,
        bytes: ByteArray,
        kind: PersonalCaKind,
    ): String? {
        val lower = name.lowercase()
        val text = runCatching { bytes.decodeToString() }.getOrNull().orEmpty()
        val isCert = "BEGIN CERTIFICATE" in text ||
            lower.endsWith(".crt") || lower.endsWith(".cer") || lower.endsWith(".pem")
        val isKey = "PRIVATE KEY" in text || lower.endsWith(".key")
        if (!isCert && !isKey) return null
        // Normalize to canonical PEM before writing: DER certs and
        // traditional PKCS#1 / SEC1 keys (patterniha generator /
        // registry flow) are converted, never stored garbled.
        val canonical: String = runCatching {
            when {
                isCert && "BEGIN CERTIFICATE" in text -> {
                    val cert = CertificateFactory.getInstance("X.509")
                        .generateCertificate(ByteArrayInputStream(text.encodeToByteArray())) as X509Certificate
                    pem("CERTIFICATE", cert.encoded)
                }
                isCert -> {
                    val cert = CertificateFactory.getInstance("X.509")
                        .generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
                    pem("CERTIFICATE", cert.encoded)
                }
                else -> pem("PRIVATE KEY", parsePrivateKey(text).encoded)
            }
        }.getOrNull() ?: return null
        val target = if (isCert) certFile(context, kind) else keyFile(context, kind)
        writeAtomically(target, canonical)
        clearLeafContexts(kind)
        if (kind == PersonalCaKind.MITM) migrateLegacy(context)
        Log.i(TAG, "imported CA file $name -> ${target.name} (auto-saved in ${kind.dirName})")
        return target.name
    }

    /** Existing pair, generating one first when absent (relay start). */
    fun ensure(context: Context, kind: PersonalCaKind = PersonalCaKind.MITM): Material? =
        synchronized(caLock) { ensureLocked(context, kind) }

    private fun ensureLocked(context: Context, kind: PersonalCaKind): Material? {
        load(context, kind)?.let { return it }
        generate(context, kind = kind)
            .onFailure { Log.w(TAG, "${kind.subjectLabel} CA generation failed: ${it.message}") }
        return load(context, kind)
    }

    private fun clearLeafContexts(kind: PersonalCaKind) {
        leafContexts.keys.removeAll { it.startsWith(kind.name + ":") }
    }

    /**
     * Server SSLContext presenting a leaf for [host] signed by the CA.
     * EC leaf keys keep per-host generation fast; contexts are cached
     * for the process lifetime (cleared when the CA is replaced).
     */
    fun serverContext(
        context: Context,
        host: String,
        kind: PersonalCaKind = PersonalCaKind.MITM,
    ): SSLContext? {
        val clean = host.trim().trim('[', ']').lowercase()
        if (clean.isEmpty()) return null
        val cacheKey = kind.name + ":" + clean
        leafContexts[cacheKey]?.let { return it }
        // One leaf context per host even when several paired
        // apps connect to it at once (double-checked under the
        // same lock that guards CA replacement).
        return synchronized(caLock) {
            leafContexts[cacheKey]?.let { return@synchronized it }
            val ca = ensureLocked(context, kind) ?: return@synchronized null
            buildLeafContext(ca, clean, cacheKey)
        }
    }

    private fun buildLeafContext(ca: Material, clean: String, cacheKey: String): SSLContext? =
        runCatching {
            val leafPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
            val leaf = leafCertificate(ca, clean, leafPair)
            val store = KeyStore.getInstance("PKCS12").apply { load(null, null) }
            store.setKeyEntry("leaf", leafPair.private, charArrayOf(), arrayOf(leaf, ca.cert))
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(store, charArrayOf())
            SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, SecureRandom()) }
                .also { leafContexts[cacheKey] = it }
        }.onFailure { Log.w(TAG, "leaf for $clean failed: ${it.message}") }.getOrNull()

    /**
     * Save that kind's cert PEM to the phone Downloads under exactly
     * its in-app file name (mycert.crt / mhr-ca.crt). Android 10+:
     * MediaStore Downloads collection with RELATIVE_PATH=Downloads
     * (no permission needed); an earlier export of ours with the
     * same name is rewritten in place so MediaStore cannot rename
     * it to "name (1).crt". Below Android 10, or if MediaStore
     * fails: app-external Downloads dir. Returns a location label
     * ("Downloads/mhr-ca.crt" or the fallback path), null on failure.
     * Generates the CA first when absent. Never exports the key.
     */
    fun saveCertToDownloads(context: Context, kind: PersonalCaKind): String? {
        val material = ensure(context, kind) ?: return null
        val bytes = material.certPem.encodeToByteArray()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            saveViaMediaStore(context, kind.certFile, bytes)?.let { return it }
            Log.w(TAG, "MediaStore Downloads save failed for ${kind.certFile}; using app-external fallback")
        }
        return runCatching {
            val dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                ?: File(context.filesDir, "downloads")
            dir.mkdirs()
            File(dir, kind.certFile).writeBytes(bytes)
            File(dir, kind.certFile).absolutePath
        }.onFailure { Log.w(TAG, "Downloads fallback save failed: ${it.message}") }.getOrNull()
    }

    @androidx.annotation.RequiresApi(Build.VERSION_CODES.Q)
    private fun saveViaMediaStore(context: Context, fileName: String, bytes: ByteArray): String? =
        runCatching {
            val resolver = context.contentResolver
            val collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI
            // Rewrite our previous export in place (exact name kept);
            // entries we do not own fail to open and are left alone.
            val existing = resolver.query(
                collection,
                arrayOf(MediaStore.Downloads._ID),
                "${MediaStore.Downloads.DISPLAY_NAME} = ? AND ${MediaStore.Downloads.RELATIVE_PATH} = ?",
                arrayOf(fileName, Environment.DIRECTORY_DOWNLOADS + "/"),
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    android.content.ContentUris.withAppendedId(collection, cursor.getLong(0))
                } else {
                    null
                }
            }
            if (existing != null) {
                val wrote = runCatching {
                    resolver.openOutputStream(existing, "wt")?.use { it.write(bytes) } != null
                }.getOrDefault(false)
                if (wrote) return@runCatching "Downloads/$fileName"
            }
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                put(MediaStore.Downloads.MIME_TYPE, "application/x-x509-ca-cert")
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = resolver.insert(collection, values) ?: return@runCatching null
            try {
                resolver.openOutputStream(uri)?.use { it.write(bytes) }
                    ?: error("no output stream for $uri")
                resolver.update(
                    uri,
                    ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) },
                    null,
                    null,
                )
            } catch (t: Throwable) {
                runCatching { resolver.delete(uri, null, null) }
                throw t
            }
            // Report the name MediaStore actually kept (it renames on
            // collision with a file we do not own) instead of lying.
            val actual = resolver.query(
                uri,
                arrayOf(MediaStore.Downloads.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { if (it.moveToFirst()) it.getString(0) else null }
            "Downloads/" + (actual ?: fileName)
        }.onFailure { Log.w(TAG, "MediaStore save of $fileName failed: ${it.message}") }.getOrNull()

    private fun leafCertificate(ca: Material, host: String, pair: KeyPair): X509Certificate {
        val now = System.currentTimeMillis()
        return buildCertificate(
            issuerNameDer = ca.cert.subjectX500Principal.encoded,
            subjectCn = host,
            subjectOrg = null,
            subjectPublic = pair.public,
            issuerKey = ca.key,
            notBefore = Date(now - 60_000),
            notAfter = Date(now + 397L * 24 * 3600 * 1000),
            isCa = false,
            sanHost = host,
            authorityKeyId = subjectKeyId(ca.cert.publicKey),
        )
    }

    /**
     * Minimal X.509 v3 builder on bcprov's ASN.1 (bcpkix is not a
     * dependency): TBSCertificate assembled by hand, signed with
     * SHA256withRSA/ECDSA. Extensions: basicConstraints (critical),
     * keyUsage (critical), extKeyUsage serverAuth + SAN for leaves,
     * subject/authority key identifiers.
     */
    private fun buildCertificate(
        issuerNameDer: ByteArray?,
        subjectCn: String,
        subjectOrg: String?,
        subjectPublic: java.security.PublicKey,
        issuerKey: PrivateKey,
        notBefore: Date,
        notAfter: Date,
        isCa: Boolean,
        sanHost: String?,
        authorityKeyId: ByteArray?,
    ): X509Certificate {
        val random = SecureRandom()
        val subjectName = nameDer(subjectCn, subjectOrg)
        val issuerName = issuerNameDer?.let { ASN1Primitive.fromByteArray(it) }
            ?: ASN1Primitive.fromByteArray(subjectName)
        val algorithm = signatureAlgorithm(issuerKey)

        val extensions = ASN1EncodableVector().apply {
            add(extension(OID_BASIC_CONSTRAINTS, critical = true, value = DERSequence(
                ASN1EncodableVector().apply { if (isCa) add(ASN1Boolean.TRUE) },
            )))
            // keyUsage bits: digitalSignature(0) keyEncipherment(2)
            // keyCertSign(5) cRLSign(6); DERBitString takes the
            // unused-bit count of the final byte.
            val usage = if (isCa) {
                DERBitString(byteArrayOf(0x06), 1) // bits 5,6
            } else {
                DERBitString(byteArrayOf(0xA0.toByte()), 5) // bits 0,2
            }
            add(extension(OID_KEY_USAGE, critical = true, value = usage))
            if (!isCa) {
                add(extension(OID_EXT_KEY_USAGE, critical = false, value = DERSequence(
                    ASN1EncodableVector().apply { add(ASN1ObjectIdentifier(OID_SERVER_AUTH)) },
                )))
            }
            if (sanHost != null) {
                val isIp = sanHost.all { it.isDigit() || it == '.' } || ':' in sanHost
                val generalName = if (isIp) {
                    DERTaggedObject(false, 7, DEROctetString(InetAddress.getByName(sanHost).address))
                } else {
                    DERTaggedObject(false, 2, DERIA5String(sanHost))
                }
                add(extension(OID_SUBJECT_ALT_NAME, critical = false, value = DERSequence(
                    ASN1EncodableVector().apply { add(generalName) },
                )))
            }
            add(extension(
                OID_SUBJECT_KEY_ID, critical = false,
                value = DEROctetString(subjectKeyId(subjectPublic)),
            ))
            if (authorityKeyId != null) {
                add(extension(OID_AUTHORITY_KEY_ID, critical = false, value = DERSequence(
                    ASN1EncodableVector().apply {
                        add(DERTaggedObject(false, 0, DEROctetString(authorityKeyId)))
                    },
                )))
            }
        }

        val tbs = DERSequence(ASN1EncodableVector().apply {
            add(DERTaggedObject(true, 0, ASN1Integer(2))) // v3
            add(ASN1Integer(BigInteger(64, random).abs().add(BigInteger.ONE)))
            add(algorithm)
            add(issuerName)
            add(DERSequence(ASN1EncodableVector().apply {
                add(DERUTCTime(notBefore))
                add(DERUTCTime(notAfter))
            }))
            add(ASN1Primitive.fromByteArray(subjectName))
            add(ASN1Primitive.fromByteArray(subjectPublic.encoded))
            add(DERTaggedObject(true, 3, DERSequence(extensions)))
        })
        val signature = java.security.Signature.getInstance(
            if (issuerKey.algorithm == "EC") "SHA256withECDSA" else "SHA256withRSA",
        ).apply {
            initSign(issuerKey)
            update(tbs.encoded)
        }.sign()
        val certificate = DERSequence(ASN1EncodableVector().apply {
            add(tbs)
            add(algorithm)
            add(DERBitString(signature))
        })
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(certificate.encoded)) as X509Certificate
    }

    private fun nameDer(cn: String, org: String?): ByteArray {
        fun rdn(oid: String, value: String) = DERSet(
            DERSequence(ASN1EncodableVector().apply {
                add(ASN1ObjectIdentifier(oid))
                add(DERUTF8String(value))
            }),
        )
        return DERSequence(ASN1EncodableVector().apply {
            if (org != null) add(rdn("2.5.4.10", org))
            add(rdn("2.5.4.3", cn))
        }).encoded
    }

    private fun extension(oid: String, critical: Boolean, value: ASN1Primitive): DERSequence =
        DERSequence(ASN1EncodableVector().apply {
            add(ASN1ObjectIdentifier(oid))
            if (critical) add(ASN1Boolean.TRUE)
            add(DEROctetString(value.encoded))
        })

    private fun signatureAlgorithm(key: PrivateKey): DERSequence =
        if (key.algorithm == "EC") {
            DERSequence(ASN1EncodableVector().apply {
                add(ASN1ObjectIdentifier("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256
            })
        } else {
            DERSequence(ASN1EncodableVector().apply {
                add(ASN1ObjectIdentifier("1.2.840.113549.1.1.11")) // sha256WithRSAEncryption
                add(DERNull.INSTANCE)
            })
        }

    /** SHA-1 of the subjectPublicKey BIT STRING contents. */
    private fun subjectKeyId(publicKey: java.security.PublicKey): ByteArray {
        val spki = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(publicKey.encoded))
        val bits = DERBitString.getInstance(spki.getObjectAt(1)).bytes
        return java.security.MessageDigest.getInstance("SHA-1").digest(bits)
    }

    private fun parsePrivateKey(pemText: String): PrivateKey {
        val body = pemText.lineSequence()
            .filter { it.isNotBlank() && !it.startsWith("-----") }
            .joinToString("")
        val der = Base64.getMimeDecoder().decode(body)
        for (algorithm in listOf("RSA", "EC")) {
            runCatching {
                return KeyFactory.getInstance(algorithm).generatePrivate(PKCS8EncodedKeySpec(der))
            }
        }
        // Traditional PKCS#1 (RSA PRIVATE KEY) / SEC1 (EC PRIVATE KEY):
        // wrap in PKCS#8 PrivateKeyInfo so the pair loads everywhere.
        val oid = when {
            "RSA PRIVATE KEY" in pemText -> "1.2.840.113549.1.1.1"
            "EC PRIVATE KEY" in pemText -> "1.2.840.10045.2.1"
            else -> null
        } ?: throw IllegalArgumentException("CA key is not a PKCS#8/PKCS#1/SEC1 RSA/EC key")
        val algorithmId = DERSequence(ASN1EncodableVector().apply {
            add(ASN1ObjectIdentifier(oid))
            if (oid.endsWith("113549.1.1.1")) add(DERNull.INSTANCE)
        })
        val pkcs8 = DERSequence(ASN1EncodableVector().apply {
            add(ASN1Integer(0))
            add(algorithmId)
            add(DEROctetString(der))
        }).encoded
        for (algorithm in listOf("RSA", "EC")) {
            runCatching {
                return KeyFactory.getInstance(algorithm).generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            }
        }
        throw IllegalArgumentException("CA key is not a PKCS#8/PKCS#1/SEC1 RSA/EC key")
    }

    private fun writeAtomically(target: File, text: String) {
        // Unique temp per writer: a shared "<name>.tmp" let two
        // concurrent CA generations interleave into one file.
        val temp = File(
            target.parentFile,
            target.name + "." + Thread.currentThread().id + "." +
                System.nanoTime() + ".tmp",
        )
        temp.writeText(text)
        if (!temp.renameTo(target)) {
            target.writeText(text)
            temp.delete()
        }
    }

    private fun pem(type: String, der: ByteArray): String =
        "-----BEGIN $type-----\n" +
            Base64.getMimeEncoder(64, "\n".encodeToByteArray()).encodeToString(der) +
            "\n-----END $type-----\n"

    private const val OID_BASIC_CONSTRAINTS = "2.5.29.19"
    private const val OID_KEY_USAGE = "2.5.29.15"
    private const val OID_EXT_KEY_USAGE = "2.5.29.37"
    private const val OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
    private const val OID_SUBJECT_ALT_NAME = "2.5.29.17"
    private const val OID_SUBJECT_KEY_ID = "2.5.29.14"
    private const val OID_AUTHORITY_KEY_ID = "2.5.29.35"
}
