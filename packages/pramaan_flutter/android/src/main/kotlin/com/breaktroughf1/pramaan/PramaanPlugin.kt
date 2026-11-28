package com.breaktroughf1.pramaan

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android side of pramaan_flutter.
 *
 * Keys are P-256, live in the Android Keystore (StrongBox when available,
 * otherwise the TEE), carry a Key Attestation certificate chain over the
 * server challenge, and can only sign inside a BiometricPrompt CryptoObject.
 * Every signature therefore needs a fresh user authentication, and the
 * hardware-enforced userAuthType in the attestation lets the server count
 * the biometric as an attested inherence factor.
 *
 * The host activity must extend FlutterFragmentActivity.
 */
class PramaanPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware {
    private lateinit var channel: MethodChannel
    private var activity: FragmentActivity? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel = MethodChannel(binding.binaryMessenger, CHANNEL)
        channel.setMethodCallHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity as? FragmentActivity
    }

    override fun onDetachedFromActivityForConfigChanges() { activity = null }
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) = onAttachedToActivity(binding)
    override fun onDetachedFromActivity() { activity = null }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        try {
            when (call.method) {
                "capabilities" -> result.success(capabilities())
                "createKey" -> result.success(
                    createKey(
                        call.argument<String>("alias")!!,
                        call.argument<ByteArray>("challenge")!!,
                        call.argument<Boolean>("allowDeviceCredential") ?: false,
                    )
                )
                "sign" -> sign(
                    call.argument<String>("alias")!!,
                    call.argument<ByteArray>("payload")!!,
                    call.argument<String>("title")!!,
                    call.argument<String>("subtitle")!!,
                    call.argument<Boolean>("allowDeviceCredential") ?: false,
                    result,
                )
                "hasKey" -> result.success(keyStore().containsAlias(call.argument<String>("alias")!!))
                "deleteKey" -> {
                    keyStore().deleteEntry(call.argument<String>("alias")!!)
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            result.error("KEY_INVALIDATED", "Biometric enrolment changed; bind the device again", null)
        } catch (e: Exception) {
            result.error("KEYSTORE_ERROR", e.javaClass.simpleName + ": " + e.message, null)
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun capabilities(): Map<String, Any> {
        val ctx = activity ?: throw IllegalStateException("no activity attached")
        val strongBox = Build.VERSION.SDK_INT >= 28 &&
            ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val bio = BiometricManager.from(ctx).canAuthenticate(BIOMETRIC_STRONG)
        return mapOf(
            "platform" to "android",
            "hardwareKeys" to true,
            "strongBox" to strongBox,
            "biometricReady" to (bio == BiometricManager.BIOMETRIC_SUCCESS),
            "biometricStatus" to bio,
        )
    }

    private fun spec(alias: String, challenge: ByteArray, strongBox: Boolean, allowDeviceCredential: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) {
            val types = if (allowDeviceCredential) {
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            } else {
                KeyProperties.AUTH_BIOMETRIC_STRONG
            }
            b.setUserAuthenticationParameters(0, types) // 0 = authenticate every use
        } else {
            @Suppress("DEPRECATION")
            b.setUserAuthenticationValidityDurationSeconds(-1) // every use, biometric
        }
        if (strongBox && Build.VERSION.SDK_INT >= 28) b.setIsStrongBoxBacked(true)
        return b.build()
    }

    private fun createKey(alias: String, challenge: ByteArray, allowDeviceCredential: Boolean): Map<String, Any> {
        val ks = keyStore()
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        var strongBox = Build.VERSION.SDK_INT >= 28
        try {
            kpg.initialize(spec(alias, challenge, strongBox, allowDeviceCredential))
            kpg.generateKeyPair()
        } catch (e: Exception) {
            if (!strongBox || !isStrongBoxUnavailable(e)) throw e
            strongBox = false
            kpg.initialize(spec(alias, challenge, false, allowDeviceCredential))
            kpg.generateKeyPair()
        }
        val chain = ks.getCertificateChain(alias) ?: throw IllegalStateException("no attestation chain")
        return mapOf(
            "format" to "android-key",
            "publicKey" to chain[0].publicKey.encoded, // X.509 SubjectPublicKeyInfo
            "certChain" to chain.map { it.encoded },
            "strongBox" to strongBox,
        )
    }

    private fun isStrongBoxUnavailable(e: Exception): Boolean =
        Build.VERSION.SDK_INT >= 28 && (e is StrongBoxUnavailableException || e.cause is StrongBoxUnavailableException)

    private fun sign(
        alias: String,
        payload: ByteArray,
        title: String,
        subtitle: String,
        allowDeviceCredential: Boolean,
        result: MethodChannel.Result,
    ) {
        val act = activity
        if (act == null) {
            result.error("NO_ACTIVITY", "The host activity must extend FlutterFragmentActivity", null)
            return
        }
        val key = keyStore().getKey(alias, null) as? PrivateKey
        if (key == null) {
            result.error("NO_KEY", "No key under alias $alias", null)
            return
        }
        val signature = Signature.getInstance("SHA256withECDSA")
        try {
            signature.initSign(key)
        } catch (e: KeyPermanentlyInvalidatedException) {
            result.error("KEY_INVALIDATED", "Biometric enrolment changed; bind the device again", null)
            return
        }
        val replied = AtomicBoolean(false)
        fun once(block: () -> Unit) { if (replied.compareAndSet(false, true)) block() }

        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(res: BiometricPrompt.AuthenticationResult) {
                once {
                    try {
                        val s = res.cryptoObject?.signature ?: throw IllegalStateException("no crypto object")
                        s.update(payload)
                        result.success(s.sign()) // DER-encoded ECDSA signature
                    } catch (e: Exception) {
                        result.error("SIGN_FAILED", e.message, null)
                    }
                }
            }

            override fun onAuthenticationError(code: Int, msg: CharSequence) {
                val mapped = when (code) {
                    BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                    BiometricPrompt.ERROR_CANCELED -> "CANCELLED"
                    BiometricPrompt.ERROR_LOCKOUT, BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "LOCKOUT"
                    BiometricPrompt.ERROR_NO_BIOMETRICS, BiometricPrompt.ERROR_HW_NOT_PRESENT,
                    BiometricPrompt.ERROR_HW_UNAVAILABLE -> "NO_BIOMETRIC"
                    else -> "AUTH_ERROR"
                }
                once { result.error(mapped, msg.toString(), code) }
            }
            // onAuthenticationFailed (one bad finger) lets the prompt retry; no reply.
        }
        val builder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setConfirmationRequired(true)
        if (allowDeviceCredential && Build.VERSION.SDK_INT >= 30) {
            // Device credential with a CryptoObject needs API 30 and forbids a
            // negative button.
            builder.setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
        } else {
            builder.setAllowedAuthenticators(BIOMETRIC_STRONG).setNegativeButtonText("Cancel")
        }
        val info = builder.build()
        act.runOnUiThread {
            BiometricPrompt(act, ContextCompat.getMainExecutor(act), callback)
                .authenticate(info, BiometricPrompt.CryptoObject(signature))
        }
    }

    companion object {
        const val CHANNEL = "com.breaktroughf1.pramaan/keys"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    }
}
