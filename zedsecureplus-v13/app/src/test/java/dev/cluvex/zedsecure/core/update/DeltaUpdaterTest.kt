package dev.cluvex.zedsecure.core.update

import dev.cluvex.zedsecure.data.update.DeltaUpdateInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Pure-logic guards for the delta updater: the manifest must never be
 * able to turn a filename into a path escape, point the download at
 * an arbitrary host, stream unbounded bytes, or pin a different APK
 * than the one it promises.
 */
class DeltaUpdaterTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun containedFileAcceptsFixedNameInsideDir() {
        val dir = tmp.newFolder("updates")
        val file = DeltaUpdater.containedFile(dir, "update-42.patch")
        assertEquals(dir.canonicalFile, file.canonicalFile.parentFile)
    }

    @Test
    fun containedFileRejectsTraversal() {
        val dir = tmp.newFolder("updates")
        assertThrows(IllegalArgumentException::class.java) {
            DeltaUpdater.containedFile(dir, "../../shared_prefs/prefs.xml")
        }
        assertThrows(IllegalArgumentException::class.java) {
            DeltaUpdater.containedFile(dir, "../escape.patch")
        }
        assertThrows(IllegalArgumentException::class.java) {
            DeltaUpdater.containedFile(dir, "sub/dir.patch")
        }
    }

    @Test
    fun containedFileRejectsAbsolutePath() {
        val dir = tmp.newFolder("updates")
        val outside = File(tmp.root, "outside.patch").absolutePath
        assertThrows(IllegalArgumentException::class.java) {
            DeltaUpdater.containedFile(dir, outside)
        }
    }

    @Test
    fun containedFileRejectsSymlinkEscape() {
        val dir = tmp.newFolder("updates")
        val outside = tmp.newFile("outside.xml")
        val link = File(dir, "update-42.patch")
        runCatching {
            java.nio.file.Files.createSymbolicLink(link.toPath(), outside.toPath())
        }.getOrElse { return } // filesystem without symlinks: nothing to check
        assertThrows(IllegalArgumentException::class.java) {
            DeltaUpdater.containedFile(dir, "update-42.patch")
        }
    }

    @Test
    fun allowedUrlsAreHttpsGitHubOnly() {
        assertTrue(
            DeltaUpdater.isAllowedUpdateUrl(
                "https://github.com/vibecoder-ir/ZedSecurePlus/releases/download/merged-core-v1/delta.patch",
            ),
        )
        assertTrue(
            DeltaUpdater.isAllowedUpdateUrl(
                "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sig=x",
            ),
        )
        assertTrue(
            DeltaUpdater.isAllowedUpdateUrl(
                "https://objects.githubusercontent.com/github-production-release-asset/1/2",
            ),
        )
        // Plain http, lookalike hosts, userinfo tricks, odd ports.
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("http://github.com/x/y.patch"))
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("https://github.com.evil.example/x.patch"))
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("https://evil.example/github.com/x.patch"))
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("https://github.com@evil.example/x.patch"))
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("https://user@github.com/x.patch"))
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("https://github.com:8443/x.patch"))
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("file:///etc/passwd"))
        assertFalse(DeltaUpdater.isAllowedUpdateUrl("not a url"))
    }

    @Test
    fun downloadCapPinsManifestSize() {
        assertEquals(3_000_000L, DeltaUpdater.downloadCap(3_000_000L))
        assertEquals(DeltaUpdater.MAX_DOWNLOAD_BYTES, DeltaUpdater.downloadCap(0L))
        assertEquals(DeltaUpdater.MAX_DOWNLOAD_BYTES, DeltaUpdater.downloadCap(-1L))
        // A manifest claiming an absurd size cannot raise the cap.
        assertEquals(
            DeltaUpdater.MAX_DOWNLOAD_BYTES,
            DeltaUpdater.downloadCap(Long.MAX_VALUE),
        )
    }

    @Test
    fun headerMustPinManifestApkAndVersion() {
        val info = DeltaUpdateInfo(
            versionName = "9.0",
            versionCode = 90L,
            apkUrl = "https://github.com/example/app.apk",
            apkSha256 = "AB12",
            apkSize = 1L,
            delta = null,
        )
        val header = DeltaPatch.Header(
            oldSize = 1L,
            newSize = 2L,
            oldSha256 = "00",
            newSha256 = "ab12",
            toVersionCode = 90L,
        )
        assertTrue(DeltaUpdater.headerMatchesManifest(header, info))
        assertFalse(
            DeltaUpdater.headerMatchesManifest(header.copy(newSha256 = "cd34"), info),
        )
        assertFalse(
            DeltaUpdater.headerMatchesManifest(header.copy(toVersionCode = 91L), info),
        )
    }
}
