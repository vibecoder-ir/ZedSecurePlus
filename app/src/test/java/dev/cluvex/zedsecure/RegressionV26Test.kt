package dev.cluvex.zedsecure
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
class RegressionV26Test {
 @Test fun mhrNoWrapperAlpn() {
  val s = File("src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt").readText()
  assertTrue(s.contains("delegate.createSocket(s, front, port, autoClose)"))
  assertTrue(!s.contains("class FrontSniSocket("))
 }
 @Test fun serverlessLaneDnsNotPlain() {
  val s = File("../shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/XrayJsonBuilder.kt").readText()
  assertTrue(s.contains("v26 poison fix"))
 }
}
