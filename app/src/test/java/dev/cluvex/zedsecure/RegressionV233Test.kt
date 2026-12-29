package dev.cluvex.zedsecure
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
class RegressionV233Test {
  private fun read(p:String)=File(p).readText()
  @Test fun mhrMatchesUpstream(){
    val c=read("app/src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt")
    assertTrue(c.contains("\"r\", true")); assertTrue(!c.contains("\"r\", false"))
    assertTrue(c.contains("_pad")); assertTrue(!c.contains("Accept: application/json, text/plain"))
    assertTrue(c.contains("val failure = \"fronted relay"))
  }
  @Test fun perAppCollapsed(){
    val u=read("shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/settings/PerAppProxyScreen.kt")
    assertTrue(u.contains("if (lazyInfoExpanded) laneDetails"))
    assertTrue(u.contains("mutableStateOf(false)"))
  }
}
