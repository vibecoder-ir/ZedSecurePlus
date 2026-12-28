package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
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
 * The user's own MITM CA (mycert.crt / mycert.key), generated in-app
 * instead of patterniha's certificate_generator.bat / a website.
 *
 * The pair lives in filesDir/assets — the directory XrayController
 * hands the core as its asset dir — because the MITM-DomainFronting
 * configs reference the bare filenames and the core resolves them
 * there. The same CA signs the per-host leaf certificates the Apps
 * Script fetch relay terminates TLS with, so one Android user-CA
 * install covers both.
 *
 * The private key never leaves the app files dir except through an
 * explicit user export; the UI shares only mycert.crt by default.
 */
object MitmCa {
    private const val TAG = "MitmCa"

    data class State(
        val present: Boolean,
        val subject: String = "",
        val notAfterMs: Long = 0,
        val fingerprintSha256: String = "",
    )

    class Material(val cert: X509Certificate, val key: PrivateKey, val certPem: String, val keyPem: String)

    private val leafContexts = ConcurrentHashMap<String, SSLContext>()

    fun assetDir(context: Context): File = File(context.filesDir, "assets").apply { mkdirs() }

    fun certFile(context: Context): File = File(assetDir(context), MitmDomainFronting.CERT_FILE)

    fun keyFile(context: Context): File = File(assetDir(context), MitmDomainFronting.KEY_FILE)

    fun state(context: Context): State {
        val material = load(context) ?: return State(present = false)
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(material.cert.encoded)
        return State(
            present = true,
            subject = material.cert.subjectX500Principal.name,
            notAfterMs = material.cert.notAfter.time,
            fingerprintSha256 = digest.joinToString(":") { "%02X".format(it) },
        )
    }

    /** Existing pair, or null when missing/unreadable. Never regenerates. */
    fun load(context: Context): Material? {
        val crt = certFile(context)
        val key = keyFile(context)
        if (!crt.isFile || !key.isFile) return null
        return runCatching {
            val certPem = crt.readText()
            val keyPem = key.readText()
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certPem.encodeToByteArray())) as X509Certificate
            Material(cert, parsePrivateKey(keyPem), certPem, keyPem)
        }.onFailure { Log.w(TAG, "stored mycert pair unreadable: ${it.message}") }.getOrNull()
    }

    /**
     * Generates a fresh RSA-2048 CA (CA:TRUE, keyCertSign) and writes
     * mycert.crt/mycert.key. Refuses to overwrite an existing pair
     * unless [force] — replacing the CA silently breaks every browser
     * that trusted the old one.
     */
    fun generate(context: Context, force: Boolean = false): Result<State> = runCatching {
        if (!force && load(context) != null) return@runCatching state(context)
        val random = SecureRandom()
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, random) }.generateKeyPair()
        val suffix = "%04x".format(random.nextInt(0x10000))
        val now = System.currentTimeMillis()
        val cert = buildCertificate(
            issuerNameDer = null,
            subjectCn = "ZedSecure MITM CA $suffix",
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
        writeAtomically(certFile(context), certPem)
        writeAtomically(keyFile(context), keyPem)
        leafContexts.clear()
        Log.i(TAG, "generated personal MITM CA ${cert.subjectX500Principal.name}")
        state(context)
    }

    /** Existing pair, generating one first when absent (relay start). */
    fun ensure(context: Context): Material? {
        load(context)?.let { return it }
        generate(context).onFailure { Log.w(TAG, "CA generation failed: ${it.message}") }
        return load(context)
    }

    /**
     * Server SSLContext presenting a leaf for [host] signed by the CA.
     * EC leaf keys keep per-host generation fast; contexts are cached
     * for the process lifetime (cleared when the CA is replaced).
     */
    fun serverContext(context: Context, host: String): SSLContext? {
        val clean = host.trim().trim('[', ']').lowercase()
        if (clean.isEmpty()) return null
        leafContexts[clean]?.let { return it }
        val ca = ensure(context) ?: return null
        return runCatching {
            val leafPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
            val leaf = leafCertificate(ca, clean, leafPair)
            val store = KeyStore.getInstance("PKCS12").apply { load(null, null) }
            store.setKeyEntry("leaf", leafPair.private, charArrayOf(), arrayOf(leaf, ca.cert))
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(store, charArrayOf())
            SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, SecureRandom()) }
                .also { leafContexts[clean] = it }
        }.onFailure { Log.w(TAG, "leaf for $clean failed: ${it.message}") }.getOrNull()
    }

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
        val spec = PKCS8EncodedKeySpec(der)
        for (algorithm in listOf("RSA", "EC")) {
            runCatching { return KeyFactory.getInstance(algorithm).generatePrivate(spec) }
        }
        throw IllegalArgumentException("mycert.key is not a PKCS#8 RSA/EC key")
    }

    private fun writeAtomically(target: File, text: String) {
        val temp = File(target.parentFile, target.name + ".tmp")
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
