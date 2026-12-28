package dev.cluvex.zedsecure.domain.ai

import dev.cluvex.zedsecure.crypto.SecretSeal
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

enum class AiProvider(

    val label: String,

    val keyUrl: String,
) {
    GEMINI("Google Gemini", "https://aistudio.google.com/apikey"),
    CLAUDE("Anthropic Claude", "https://console.anthropic.com/settings/keys"),
    OPENAI("OpenAI ChatGPT", "https://platform.openai.com/api-keys"),
}

@Serializable
data class AiModel(
    val id: String,
    val label: String = id,

    val contextTokens: Long = 0,
)

@Serializable
data class AiSettings(
    val enabled: Boolean = false,
    val provider: AiProvider = AiProvider.GEMINI,
    @SerialName("keys") val sealedKeys: Map<String, String> = emptyMap(),
    val models: Map<String, String> = emptyMap(),

    val extraPrompt: String = "",

    val allowChanges: Boolean = true,

    val keepHistory: Boolean = false,
) {
    fun key(provider: AiProvider = this.provider): String =
        sealedKeys[provider.name]?.takeIf { it.isNotBlank() }?.let { openSecret(it, provider) }.orEmpty()

    fun hasKey(provider: AiProvider = this.provider): Boolean =
        !sealedKeys[provider.name].isNullOrBlank()

    fun model(provider: AiProvider = this.provider): String =
        models[provider.name]?.takeIf { it.isNotBlank() }.orEmpty()

    fun isReady(provider: AiProvider = this.provider): Boolean =
        enabled && hasKey(provider) && model(provider).isNotBlank()

    fun withKey(provider: AiProvider, plain: String): AiSettings = copy(
        sealedKeys = sealedKeys.toMutableMap().apply {
            if (plain.isBlank()) remove(provider.name) else put(provider.name, sealSecret(plain, provider))
        },
    )

    fun withModel(provider: AiProvider, id: String): AiSettings =
        copy(models = models.toMutableMap().apply { put(provider.name, id) })

    /** Re-seal any legacy/plaintext keys in the new format (load-time migration). */
    fun migrated(): AiSettings {
        if (sealedKeys.values.none { SecretSeal.needsMigration(it) }) return this
        return copy(
            sealedKeys = sealedKeys.mapValues { (name, stored) ->
                val provider = AiProvider.entries.firstOrNull { it.name == name }
                if (provider == null) stored
                else SecretSeal.migrateValue(stored, aad(provider)) ?: stored
            },
        )
    }

    companion object {
        const val SEALED_PREFIX = SecretSeal.PREFIX

        private fun aad(provider: AiProvider): String = "ai-key:${provider.name}"

        /** Throws on failure — an AI key is never stored as plaintext. */
        internal fun sealSecret(plain: String, provider: AiProvider): String =
            SecretSeal.seal(plain, aad(provider))

        internal fun openSecret(stored: String, provider: AiProvider): String =
            SecretSeal.open(stored, aad(provider)).orEmpty()
    }
}

enum class AiRole { USER, ASSISTANT, TOOL }

@Serializable
data class AiToolCall(val id: String, val name: String, val argumentsJson: String)

@Serializable
data class AiToolResult(val id: String, val name: String, val content: String, val failed: Boolean = false)

@Serializable
data class AiTurn(
    val role: AiRole,
    val text: String = "",
    val calls: List<AiToolCall> = emptyList(),
    val results: List<AiToolResult> = emptyList(),

    val error: String? = null,
)

data class AiTool(
    val name: String,
    val description: String,
    val parametersJson: String,

    val destructive: Boolean = false,
)

sealed interface AiReply {
    data class Ok(val turn: AiTurn) : AiReply

    data class Failed(val message: String, val status: Int = 0) : AiReply
}
