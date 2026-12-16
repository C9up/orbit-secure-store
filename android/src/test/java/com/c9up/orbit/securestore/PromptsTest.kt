package com.c9up.orbit.securestore

import org.junit.Assert.assertEquals
import org.junit.Test

class PromptsTest {
  @Test
  fun showsThePlatformPromptOnOrbitsPlainActivityFromAndroid9() {
    // orbit's host, OrbitActivity, is a plain Activity: requireAuthentication
    // must still reach a prompt there (Android 13 here, the phone of the bug).
    assertEquals(Prompt.PLATFORM, Prompts.of(fragmentActivity = false, sdk = 33))
    assertEquals(Prompt.PLATFORM, Prompts.of(fragmentActivity = false, sdk = 28))
  }

  @Test
  fun keepsAndroidxInAFragmentActivity() {
    assertEquals(Prompt.ANDROIDX, Prompts.of(fragmentActivity = true, sdk = 24))
    assertEquals(Prompt.ANDROIDX, Prompts.of(fragmentActivity = true, sdk = 36))
  }

  @Test
  fun hasNoPromptOnAPlainActivityBelowAndroid9() {
    assertEquals(Prompt.NONE, Prompts.of(fragmentActivity = false, sdk = 27))
  }
}
