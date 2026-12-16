package com.c9up.orbit.securestore

/** Which biometric prompt an activity can show. */
internal enum class Prompt {
    /** androidx.biometric's, which needs a FragmentActivity and works from API 23. */
    ANDROIDX,

    /** The platform's android.hardware.biometrics.BiometricPrompt, from any Activity, from API 28. */
    PLATFORM,

    /** None: a plain Activity below Android 9. */
    NONE,
}

internal object Prompts {
    private const val ANDROID_9 = 28

    /**
     * The prompt for the activity on screen. orbit's own host
     * (`OrbitActivity`, which `ream android:*` makes the app's MainActivity)
     * is a plain Activity, not the FragmentActivity androidx needs: there the
     * platform's prompt, which androidx itself wraps from Android 9. A
     * FragmentActivity (an app that hosts orbit in its own AppCompat
     * activity) keeps androidx, with its fixes for some Android 9 phones.
     */
    fun of(fragmentActivity: Boolean, sdk: Int): Prompt =
        when {
            fragmentActivity -> Prompt.ANDROIDX
            sdk >= ANDROID_9 -> Prompt.PLATFORM
            else -> Prompt.NONE
        }
}
