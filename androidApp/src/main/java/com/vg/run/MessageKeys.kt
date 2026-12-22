package com.vg.run

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.KeyboardType
import com.vg.run.ui.theme.RunWhite

// ---------------------------------------------------------------------------
// The message field of a conversation. On the Maximum level it is typed on the
// app's own keys like every other text field (OwnKeysInput.kt holds the how and
// the why); on other levels on the phone's keyboard, with suggestions kept.
// ---------------------------------------------------------------------------

/**
 * The message field of a conversation.
 *
 * [ownKeys] (the Maximum level): the field's input session is held by [OwnKeysScope] and
 * the app's keys type into it. Otherwise the phone's keyboard, in plain-text mode with
 * autocorrect off and the no-learning flag ([NoPersonalizedLearning]).
 */
@Composable
internal fun MessageField(
    text: String,
    onValueChange: (String) -> Unit,
    ownKeys: Boolean,
    textStyle: TextStyle,
    testTag: String,
    enabled: Boolean = true,
) {
    // keepSuggestions: on the phone's keyboard the composer keeps the suggestion strip and
    // glide typing; only the learning flag is added (secret fields also drop suggestions).
    // KeyboardOptions cannot ask for IME_FLAG_NO_PERSONALIZED_LEARNING, hence the wrapper (a
    // hint a third-party keyboard may ignore). With [ownKeys] neither is ever used while the
    // session is held; if it ever were not, the keyboard would be in its password mode.
    NoPersonalizedLearning(keepSuggestions = !ownKeys) {
        BasicTextField(
            value = text,
            onValueChange = onValueChange,
            enabled = enabled,
            textStyle = textStyle,
            cursorBrush = SolidColor(RunWhite),
            singleLine = false,
            maxLines = 4,
            keyboardOptions = if (ownKeys) {
                KeyboardOptions(keyboardType = KeyboardType.Password)
            } else {
                KeyboardOptions(keyboardType = KeyboardType.Text, autoCorrectEnabled = false)
            },
            modifier = Modifier.fillMaxWidth().testTag(testTag),
        )
    }
}
