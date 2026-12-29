package dev.cluvex.zedsecure
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
class RegressionV25Test {
 @Test fun authorityIsScriptHostNotFront() {
  val s = File("src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt").readText()
  assertTrue(s.contains(".url(\"https://\$hostHeader\$path\")"))
  assertTrue(s.contains("FrontSniSocketFactory(sslFactory, front)"))
  assertTrue(!s.contains(".url(\"https://\$front\$path\")"))
 }
}
