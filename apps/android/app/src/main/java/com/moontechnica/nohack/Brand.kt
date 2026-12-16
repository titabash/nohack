package com.moontechnica.nohack

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** 見た目の色。墨色（操作）とエメラルド（守られている状態）の 2 色で組む。 */
data class Palette(
    val bg: Color,
    val surface: Color,
    val fill: Color,
    val text: Color,
    val muted: Color,
    val line: Color,
    val accent: Color,
    val danger: Color,
    val warn: Color,
    val dark: Boolean,
)

private val Light = Palette(
    bg = Color(0xFFF5F5F2), surface = Color(0xFFFFFFFF), fill = Color(0xFFE9E9E4), text = Color(0xFF15171A),
    muted = Color(0xFF6B7078), line = Color(0xFFE1E1DB), accent = Color(0xFF0E9F6E), danger = Color(0xFFD0342C),
    warn = Color(0xFFB45309), dark = false,
)
private val Dark = Palette(
    bg = Color(0xFF101214), surface = Color(0xFF181B1F), fill = Color(0xFF23272C), text = Color(0xFFF2F2EE),
    muted = Color(0xFF9AA0A8), line = Color(0xFF2A2E34), accent = Color(0xFF2FD39B), danger = Color(0xFFFF6B60),
    warn = Color(0xFFF5A524), dark = true,
)

val LocalPalette = staticCompositionLocalOf { Light }
val Ink = Color(0xFF12151B)

/** 文字の大きさ。 */
object Type {
    val title = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.Bold, lineHeight = 30.sp)
    val heading = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.SemiBold, lineHeight = 24.sp)
    val body = TextStyle(fontSize = 16.sp, lineHeight = 23.sp)
    val sub = TextStyle(fontSize = 15.sp, lineHeight = 22.sp)
    val foot = TextStyle(fontSize = 13.sp, lineHeight = 19.sp)
}

@Composable
fun NoHackTheme(content: @Composable () -> Unit) {
    val p = if (isSystemInDarkTheme()) Dark else Light
    val scheme = (if (p.dark) darkColorScheme() else lightColorScheme()).copy(
        primary = p.accent, onPrimary = p.bg, background = p.bg, onBackground = p.text, surface = p.surface,
        onSurface = p.text, surfaceVariant = p.fill, onSurfaceVariant = p.muted, outline = p.line,
        outlineVariant = p.line, error = p.danger, surfaceContainer = p.surface, surfaceContainerHigh = p.surface,
        surfaceContainerHighest = p.fill, surfaceContainerLow = p.surface, surfaceTint = Color.Transparent,
    )
    CompositionLocalProvider(LocalPalette provides p) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

/** 主役のボタン。墨色の地に、背景色の文字。 */
@Composable
fun PrimaryButton(text: String, modifier: Modifier = Modifier, icon: ImageVector? = null, enabled: Boolean = true, onClick: () -> Unit) {
    val p = LocalPalette.current
    BigButton(text, modifier, icon, enabled, bg = p.text, fg = p.bg, onClick = onClick)
}

/** 脇役のボタン。`danger` は拒否・削除などに使う。 */
@Composable
fun SecondaryButton(text: String, modifier: Modifier = Modifier, icon: ImageVector? = null, danger: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    val p = LocalPalette.current
    BigButton(text, modifier, icon, enabled, bg = p.fill, fg = if (danger) p.danger else p.text, onClick = onClick)
}

@Composable
private fun BigButton(text: String, modifier: Modifier, icon: ImageVector?, enabled: Boolean, bg: Color, fg: Color, onClick: () -> Unit) {
    Row(
        modifier
            .fillMaxWidth()
            .height(52.dp)
            .alpha(if (enabled) 1f else 0.35f)
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Icon(icon, null, tint = fg, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(text, color = fg, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

/** 文字だけのボタン。 */
@Composable
fun LinkButton(text: String, modifier: Modifier = Modifier, color: Color = LocalPalette.current.muted, enabled: Boolean = true, onClick: () -> Unit) {
    Text(
        text,
        modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp)
            .alpha(if (enabled) 1f else 0.4f),
        color = color, style = Type.sub, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center,
    )
}

/** 丸い印。ロック・鍵など、画面の主役のアイコンに使う。 */
@Composable
fun IconBadge(icon: ImageVector, tint: Color = LocalPalette.current.text, size: Dp = 84.dp) {
    val p = LocalPalette.current
    Box(
        Modifier.size(size).clip(CircleShape).background(p.surface).border(1.dp, p.line, CircleShape).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(size * 0.42f))
    }
}

/** 題名の頭文字の四角。色は題名から決まる。 */
@Composable
fun LetterAvatar(title: String, size: Dp = 40.dp) {
    val p = LocalPalette.current
    val colors = listOf(Color(0xFF3B82F6), p.accent, Color(0xFFF59E0B), Color(0xFF8B5CF6), Color(0xFFEC4899), p.muted)
    var hash = 0u
    title.codePoints().forEach { hash = hash * 31u + it.toUInt() }
    val color = colors[(hash % 6u).toInt()]
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.27f)).background(color.copy(alpha = 0.16f)).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        Text(title.firstOrNull()?.uppercase() ?: "?", color = color, fontSize = (size.value * 0.42f).sp, fontWeight = FontWeight.Bold)
    }
}

/** NoHack の印（輪の中の鍵穴）。 */
@Composable
fun BrandMark(size: Dp = 88.dp) {
    val shape = RoundedCornerShape(size * 0.23f)
    Box(
        Modifier.shadow(14.dp, shape).size(size).clip(shape).background(Ink).border(1.dp, Color.White.copy(alpha = 0.08f), shape).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        Image(painterResource(R.drawable.mark), null, Modifier.size(size * 0.8f))
    }
}

/** 画面の下に出す知らせ。 */
@Composable
fun Toast(text: String, isError: Boolean, onClose: (() -> Unit)? = null) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier
            .fillMaxWidth()
            .shadow(10.dp, shape)
            .clip(shape)
            .background(if (isError) p.surface else p.text)
            .then(if (isError) Modifier.border(1.dp, p.danger.copy(alpha = 0.5f), shape) else Modifier)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(if (isError) Icons.Filled.Warning else Icons.Filled.CheckCircle, null, tint = if (isError) p.danger else p.accent, modifier = Modifier.size(18.dp))
        Text(text, Modifier.weight(1f), color = if (isError) p.text else p.bg, style = Type.foot)
        if (onClose != null) {
            Icon(Icons.Filled.Close, "閉じる", tint = p.muted, modifier = Modifier.size(18.dp).clip(CircleShape).clickable(onClick = onClose))
        }
    }
}
