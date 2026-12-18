package com.moontechnica.nohack

import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Typography
import androidx.compose.ui.text.intl.LocaleList
import uniffi.mobile_core.siteName
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.MutableTransitionState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

/**
 * 見た目の色「暗い金庫」。黒に近い面に、NoHack の緑だけを光らせる。
 * 赤（danger）と黄（warn）は、危険と注意のときだけ使う。
 */
data class Palette(
    /** 画面の地。 */
    val bg: Color,
    /** カード・入力欄・行の選択。 */
    val surface: Color,
    /** 2 段目の面。拒否などの 2 番目のボタン。 */
    val fill: Color,
    /** 小さな札・キー表示。 */
    val surface3: Color,
    val text: Color,
    val muted: Color,
    /** ラベル・見出しの小文字。 */
    val faint: Color,
    /** 枠線・区切り（白の 7%）。 */
    val line: Color,
    /** 緑の文字・アイコン。 */
    val accent: Color,
    /** 主ボタンの地・光。 */
    val brand: Color,
    /** 主ボタンの文字。 */
    val onBrand: Color,
    /** 緑の札の地。 */
    val brandSoft: Color,
    /** 緑の札・印の枠。 */
    val brandLine: Color,
    val danger: Color,
    val warn: Color,
)

private val Vault = Palette(
    bg = Color(0xFF07090A), surface = Color(0xFF0F1314), fill = Color(0xFF161B1D), surface3 = Color(0xFF1A2022),
    text = Color(0xFFE9EEF0), muted = Color(0xFF8A979C), faint = Color(0xFF7D8A8F), line = Color.White.copy(alpha = 0.07f),
    accent = Color(0xFF38E2A5), brand = Color(0xFF2FE0A0), onBrand = Color(0xFF04140D),
    brandSoft = Color(0xFF38E2A5).copy(alpha = 0.12f), brandLine = Color(0xFF38E2A5).copy(alpha = 0.3f),
    danger = Color(0xFFFF6B5B), warn = Color(0xFFF1C26B),
)

/** 端末の明暗の設定によらず、いつも暗い表示。 */
val LocalPalette = staticCompositionLocalOf { Vault }

/** いつも暗い画面（カメラの上など）で使う色。 */
val DarkPalette: Palette get() = Vault

/** 文字の大きさ。 */
object Type {
    val title: TextStyle get() = TextStyle(fontSize = 24.sp, fontWeight = FontWeight.Bold, lineHeight = 33.sp, localeList = textLocales)
    val heading: TextStyle get() = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.SemiBold, lineHeight = 24.sp, localeList = textLocales)
    val body: TextStyle get() = TextStyle(fontSize = 16.sp, lineHeight = 23.sp, localeList = textLocales)
    val sub: TextStyle get() = TextStyle(fontSize = 15.sp, lineHeight = 22.sp, localeList = textLocales)
    val foot: TextStyle get() = TextStyle(fontSize = 13.sp, lineHeight = 19.sp, localeList = textLocales)
    /** 区切りの見出し・行のラベル。 */
    val label: TextStyle get() = TextStyle(fontSize = 12.sp, lineHeight = 17.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.08.em, localeList = textLocales)
}

@Composable
fun NoHackTheme(content: @Composable () -> Unit) {
    val p = Vault
    val scheme = darkColorScheme(
        primary = p.brand, onPrimary = p.onBrand, background = p.bg, onBackground = p.text, surface = p.surface,
        onSurface = p.text, surfaceVariant = p.fill, onSurfaceVariant = p.muted, outline = p.line,
        outlineVariant = p.line, error = p.danger, surfaceContainer = p.fill, surfaceContainerHigh = p.fill,
        surfaceContainerHighest = p.surface3, surfaceContainerLow = p.surface, surfaceTint = Color.Transparent,
    )
    // 文字の言語は、アプリの表示言語に合わせる（日本語なら、漢字を日本語の字形で描く。既定では中国語の字形になることがある）。
    textLocales = textLocalesFor(LocalConfiguration.current.locales[0])
    val base = Typography()
    val typography = Typography(
        displayLarge = base.displayLarge.ja(), displayMedium = base.displayMedium.ja(), displaySmall = base.displaySmall.ja(),
        headlineLarge = base.headlineLarge.ja(), headlineMedium = base.headlineMedium.ja(), headlineSmall = base.headlineSmall.ja(),
        titleLarge = base.titleLarge.ja(), titleMedium = base.titleMedium.ja(), titleSmall = base.titleSmall.ja(),
        bodyLarge = base.bodyLarge.ja(), bodyMedium = base.bodyMedium.ja(), bodySmall = base.bodySmall.ja(),
        labelLarge = base.labelLarge.ja(), labelMedium = base.labelMedium.ja(), labelSmall = base.labelSmall.ja(),
    )
    CompositionLocalProvider(LocalPalette provides p) {
        MaterialTheme(colorScheme = scheme, typography = typography) {
            CompositionLocalProvider(LocalTextStyle provides LocalTextStyle.current.ja(), content = content)
        }
    }
}

/**
 * 文字を描くときの言語。日本語の表示なら ja-JP（漢字を日本語の字形で描く）、ほかは既定（null）。
 * NoHackTheme が、アプリの表示言語から決める（言語を切り替えると、画面は作り直される）。
 */
var textLocales: LocaleList? = null
    private set

private fun textLocalesFor(locale: java.util.Locale): LocaleList? = if (locale.language == "ja") LocaleList("ja-JP") else null

private fun TextStyle.ja(): TextStyle = copy(localeList = textLocales)

/** 閉じるボタン（×）。見た目は小さな丸、押せる範囲は 44dp。 */
@Composable
fun CloseButton(onClick: () -> Unit) {
    val p = LocalPalette.current
    Box(Modifier.size(44.dp).clip(CircleShape).clickable(role = Role.Button, onClick = onClick), contentAlignment = Alignment.Center) {
        Box(Modifier.size(30.dp).clip(CircleShape).background(p.surface3), contentAlignment = Alignment.Center) {
            Icon(Icons.Filled.Close, stringResource(R.string.close), tint = p.muted, modifier = Modifier.size(16.dp))
        }
    }
}

/** 画面の上部の、緑の淡いにじみ。画面の地の上、中身の下に敷く。 */
fun Modifier.topGlow(height: Dp = 420.dp, strength: Float = 1f): Modifier = drawBehind {
    val h = height.toPx()
    val center = Offset(size.width / 2f, h * 0.18f)
    val radius = maxOf(size.width * 0.8f, h * 0.75f)
    drawRect(
        Brush.radialGradient(
            0f to Color(0xFF24D695).copy(alpha = 0.22f * strength),
            0.7f to Color.Transparent,
            center = center, radius = radius,
        ),
    )
}

/** 主役のボタン。緑の地に、濃い緑の文字と、緑の影。`loading` の間は、印の代わりに進み具合の輪を出す。 */
@Composable
fun PrimaryButton(
    text: String, modifier: Modifier = Modifier, icon: ImageVector? = null, enabled: Boolean = true, loading: Boolean = false, onClick: () -> Unit,
) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(16.dp)
    BigButton(
        text, modifier.then(if (enabled) Modifier.shadow(18.dp, shape, ambientColor = p.brand, spotColor = p.brand) else Modifier),
        icon, enabled, loading, bg = p.brand, fg = p.onBrand, line = null, onClick = onClick,
    )
}

/** 脇役のボタン。`danger` は削除などに使う（文字だけ赤）。 */
@Composable
fun SecondaryButton(text: String, modifier: Modifier = Modifier, icon: ImageVector? = null, danger: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    val p = LocalPalette.current
    BigButton(text, modifier, icon, enabled, false, bg = p.fill, fg = if (danger) p.danger else p.text, line = Color.White.copy(alpha = 0.08f), onClick = onClick)
}

@Composable
private fun BigButton(text: String, modifier: Modifier, icon: ImageVector?, enabled: Boolean, loading: Boolean, bg: Color, fg: Color, line: Color?, onClick: () -> Unit) {
    val shape = RoundedCornerShape(16.dp)
    Row(
        modifier
            .fillMaxWidth()
            // 文字を大きくしている端末でも切れないように、高さは最小だけ決める。
            .heightIn(min = 56.dp)
            .alpha(if (enabled) 1f else 0.38f)
            .clip(shape)
            .background(bg)
            .then(if (line != null) Modifier.border(1.dp, line, shape) else Modifier)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (loading) {
            CircularProgressIndicator(Modifier.size(18.dp), color = fg, strokeWidth = 2.dp)
            Spacer(Modifier.width(10.dp))
        } else if (icon != null) {
            Icon(icon, null, tint = fg, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(9.dp))
        }
        // 文字を大きくしている端末では、2 行まで折り返す。
        Text(
            text, Modifier.weight(1f, fill = false), color = fg, fontSize = 16.5.sp, lineHeight = 21.sp, fontWeight = FontWeight.Bold,
            maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center,
        )
    }
}

/** 文字だけのボタン。 */
@Composable
fun LinkButton(text: String, modifier: Modifier = Modifier, color: Color = LocalPalette.current.muted, enabled: Boolean = true, onClick: () -> Unit) {
    Box(
        modifier
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(12.dp))
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp)
            .alpha(if (enabled) 1f else 0.4f),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, color = color, style = Type.sub, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
    }
}

/** 角丸の箱のアイコンボタン。見た目は 38、押せる範囲は 48。`filled` は緑の地（追加など）。 */
@Composable
fun BoxIconButton(icon: ImageVector, label: String, tint: Color? = null, filled: Boolean = false, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(12.dp)
    Box(Modifier.size(48.dp).clip(RoundedCornerShape(14.dp)).clickable(role = Role.Button, onClick = onClick), contentAlignment = Alignment.Center) {
        Box(
            Modifier.size(38.dp).clip(shape)
                .background(if (filled) p.brand else p.surface)
                .then(if (filled) Modifier else Modifier.border(1.dp, p.line, shape)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, label, tint = tint ?: if (filled) p.onBrand else Color(0xFFB8C4C8), modifier = Modifier.size(20.dp))
        }
    }
}

/** 丸い印。ロック・鍵など、画面の主役のアイコンに使う。 */
@Composable
fun IconBadge(icon: ImageVector, tint: Color = LocalPalette.current.accent, size: Dp = 84.dp) {
    val p = LocalPalette.current
    Box(
        Modifier.size(size).clip(CircleShape)
            .background(Brush.radialGradient(listOf(Color(0xFF10201A), Color(0xFF0B1110))))
            .border(1.dp, if (tint == p.accent) p.brandLine else p.line, CircleShape).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(size * 0.42f))
    }
}

/**
 * 緑の光る輪。何重かの淡い輪と外側の光で、中身（NoHack の印など）を囲む。
 * 承認・ロック・初回の画面の主役に使う。
 */
@Composable
fun GlowRing(size: Dp = 112.dp, content: @Composable BoxScope.() -> Unit) {
    val p = LocalPalette.current
    // 光は枠の外まで描く（並びの大きさは輪そのものだけ）。
    Box(
        Modifier.size(size).clearAndSetSemantics { }.drawBehind {
            val c = center
            val r = this.size.minDimension / 2f
            drawCircle(
                Brush.radialGradient(
                    0f to Color(0xFF24D695).copy(alpha = 0.30f), 0.5f to Color(0xFF24D695).copy(alpha = 0.10f), 1f to Color.Transparent,
                    center = c, radius = r + 64.dp.toPx(),
                ),
                radius = r + 64.dp.toPx(), center = c,
            )
            // 淡い輪（30 と 14）。
            drawCircle(Color(0xFF38E2A5).copy(alpha = 0.035f), radius = r + 30.dp.toPx(), center = c)
            drawCircle(Color(0xFF38E2A5).copy(alpha = 0.06f), radius = r + 14.dp.toPx(), center = c)
        },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            Modifier.matchParentSize().clip(CircleShape)
                .background(Brush.radialGradient(listOf(Color(0xFF10201A), Color(0xFF0B1110))))
                .border(1.dp, p.brandLine, CircleShape),
            contentAlignment = Alignment.Center, content = content,
        )
    }
}

/** 題名の頭文字の四角。色相ごとに、暗い地と明るい字の組（白地に色の字は使わない）。 */
@Composable
fun LetterAvatar(title: String, size: Dp = 40.dp) {
    val pairs = listOf(
        Color(0xFF1D2A4A) to Color(0xFF9DB9FF), // 青
        Color(0xFF12332A) to Color(0xFF6FE3B5), // 緑
        Color(0xFF3A2614) to Color(0xFFFFB27A), // 橙
        Color(0xFF2B2148) to Color(0xFFC3A8FF), // 紫
        Color(0xFF3D1A24) to Color(0xFFFF9AB0), // 紅
        Color(0xFF1F2629) to Color(0xFFB8C4C8), // 灰
    )
    var hash = 0u
    title.codePoints().forEach { hash = hash * 31u + it.toUInt() }
    val (bg, fg) = pairs[(hash % 6u).toInt()]
    val density = LocalDensity.current
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.275f)).background(bg).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        // 箱の大きさが決まっているので、頭文字は端末の文字の大きさの設定で広げない。
        Text(title.firstOrNull()?.uppercase() ?: "?", color = fg, fontSize = with(density) { (size * 0.43f).toSp() }, fontWeight = FontWeight.Bold)
    }
}

/** NoHack の印（輪の中の鍵穴）。暗い角丸の箱に、緑の細い線。 */
@Composable
fun BrandMark(size: Dp = 88.dp, elevation: Dp = 0.dp) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(size * 0.27f)
    Box(
        Modifier
            .then(if (elevation > 0.dp) Modifier.shadow(elevation, shape, ambientColor = p.brand, spotColor = p.brand) else Modifier)
            .size(size).clip(shape).background(Color(0xFF101614)).border(1.dp, p.brandLine, shape).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        Image(painterResource(R.drawable.mark), null, Modifier.size(size * 0.62f))
    }
}

/** NoHack の印だけ（箱なし）。光る輪の中などに置く。 */
@Composable
fun MarkImage(size: Dp) {
    Image(painterResource(R.drawable.mark), null, Modifier.size(size))
}

/** 画面の下に出す知らせ。 */
@Composable
fun Toast(text: String, isError: Boolean, onClose: (() -> Unit)? = null) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier
            .fillMaxWidth()
            .shadow(16.dp, shape)
            .clip(shape)
            .background(p.fill)
            .border(1.dp, if (isError) p.danger.copy(alpha = 0.45f) else p.brandLine, shape)
            .padding(start = 14.dp, end = if (onClose != null) 4.dp else 14.dp, top = 12.dp, bottom = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(if (isError) Icons.Filled.Warning else Icons.Filled.CheckCircle, null, tint = if (isError) p.danger else p.accent, modifier = Modifier.size(18.dp))
        Text(text, Modifier.weight(1f), color = p.text, style = Type.foot, fontWeight = FontWeight.Medium)
        if (onClose != null) {
            // 見た目は小さく、押せる範囲は広く。
            Box(Modifier.size(40.dp).clip(CircleShape).clickable(role = Role.Button, onClick = onClose), contentAlignment = Alignment.Center) {
                Icon(Icons.Filled.Close, stringResource(R.string.close), tint = p.muted, modifier = Modifier.size(18.dp))
            }
        }
    }
}

// 共通の部品

/** 暗い角丸の枠。承認の依頼や、案内のまとまりに使う。 */
@Composable
fun CardBox(
    modifier: Modifier = Modifier, spacing: Dp = 14.dp, align: Alignment.Horizontal = Alignment.Start, padding: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(20.dp)
    Column(
        modifier.fillMaxWidth().clip(shape)
            .background(Brush.verticalGradient(listOf(Color(0xFF121719), Color(0xFF0E1213))))
            .border(1.dp, Color.White.copy(alpha = 0.06f), shape).padding(padding),
        verticalArrangement = Arrangement.spacedBy(spacing), horizontalAlignment = align, content = content,
    )
}

/** カードの中の 1 行。「ラベル（細い字・54 幅）｜小さなアイコンの箱｜値」。 */
@Composable
fun FactRow(label: String, icon: @Composable () -> Unit, value: @Composable ColumnScope.() -> Unit) {
    val p = LocalPalette.current
    // 見出し語は値の上に小さく置く。値（長いドメインなど）に横幅をすべて使わせるため。
    Row(
        Modifier.fillMaxWidth().semantics(mergeDescendants = true) { }.padding(horizontal = 16.dp, vertical = 13.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top,
    ) {
        Box(Modifier.padding(top = 2.dp)) { icon() }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(label, color = p.faint, fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.SemiBold)
            value()
        }
    }
}

/** 行の小さなアイコンの箱（30）。 */
@Composable
fun FactIcon(icon: ImageVector, tint: Color = LocalPalette.current.accent, bg: Color = LocalPalette.current.brandSoft) {
    Box(Modifier.size(30.dp).clip(RoundedCornerShape(9.dp)).background(bg), contentAlignment = Alignment.Center) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(16.dp))
    }
}

/** カードの中の区切り線。 */
@Composable
fun CardLine() {
    Box(Modifier.fillMaxWidth().height(1.dp).background(Color.White.copy(alpha = 0.06f)))
}

/**
 * サイトの場所。等幅の字で、`https://`・サブドメイン・パスは薄く、登録ドメイン（`example.co.jp`）だけを明るく出す。
 * 偽のサイトを見分けられるように、途中で切らない。
 */
@Composable
fun DomainText(origin: String, modifier: Modifier = Modifier, fontSize: Float = 14f) {
    val p = LocalPalette.current
    val text = origin.trim()
    val site = remember(text) { siteName(text) }
    val split = text.indexOf("://").let { if (it >= 0) it + 3 else 0 }
    val annotated = buildAnnotatedString {
        withStyle(SpanStyle(color = p.faint)) { append(text.substring(0, split)) }
        val rest = text.substring(split)
        val end = rest.indexOfAny(charArrayOf('/', '?', '#')).let { if (it < 0) rest.length else it }
        val host = rest.substring(0, end)
        // ホスト名の末尾が登録ドメインなら、その前（サブドメイン）を薄くする。
        val at = if (site.isNotEmpty() && host.lowercase().endsWith(site)) host.length - site.length else 0
        withStyle(SpanStyle(color = p.muted)) { append(host.substring(0, at)) }
        // 登録ドメインは途中で折らない（`.co` と `.jp` が別の行に分かれないように）。前で折るのは許す。
        if (at > 0) append("\u200B")
        append(host.substring(at).replace("-", "\u2011").replace(".", "\u2060.\u2060"))
        withStyle(SpanStyle(color = p.faint)) { append(rest.substring(end)) }
    }
    Text(annotated, modifier, color = p.text, fontSize = fontSize.sp, lineHeight = (fontSize + 6).sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
}

/** 待っている間の、小さな輪と一言。 */
@Composable
fun WaitingRow(text: String, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    Row(modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(Modifier.size(16.dp), color = p.accent, strokeWidth = 2.dp)
        Text(text, Modifier.padding(start = 10.dp), color = p.muted, style = Type.foot)
    }
}

/** 丸い札。だれからの依頼か、などを一目で伝える。 */
@Composable
fun Tag(icon: ImageVector, text: String, color: Color, modifier: Modifier = Modifier) {
    val shape = RoundedCornerShape(999.dp)
    Row(
        modifier.clip(shape).background(color.copy(alpha = 0.12f)).border(1.dp, color.copy(alpha = 0.25f), shape)
            .padding(start = 9.dp, end = 12.dp, top = 6.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, null, tint = color, modifier = Modifier.size(15.dp))
        Text(text, Modifier.padding(start = 7.dp), color = color, fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

/** 状態の小さな札（面の地・細い線・緑のアイコン）。 */
@Composable
fun StatusChip(icon: ImageVector, text: String, iconTint: Color = LocalPalette.current.accent) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(10.dp)
    Row(
        Modifier.clip(shape).background(p.surface).border(1.dp, Color.White.copy(alpha = 0.06f), shape).padding(horizontal = 11.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, null, tint = iconTint, modifier = Modifier.size(14.dp))
        Text(text, Modifier.padding(start = 6.dp), color = Color(0xFFA5B2B6), fontSize = 12.5.sp, lineHeight = 17.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

/** 英大文字の小さな札（PASSKEY・2FA など）。 */
@Composable
fun MiniTag(text: String) {
    val p = LocalPalette.current
    Text(
        text, Modifier.clip(RoundedCornerShape(6.dp)).background(p.accent.copy(alpha = 0.1f)).padding(horizontal = 6.dp, vertical = 3.dp),
        color = p.accent, fontSize = 10.5.sp, lineHeight = 13.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.04.em, maxLines = 1,
    )
}

/** 見比べる番号。もともと大きいので、端末の文字の大きさの設定では広げない（はみ出さないように）。 */
@Composable
fun CodeBox(code: String, size: Dp, modifier: Modifier = Modifier, spacing: Dp = 0.dp) {
    val p = LocalPalette.current
    val density = LocalDensity.current
    val shape = RoundedCornerShape(14.dp)
    Text(
        code,
        modifier.fillMaxWidth().clip(shape).background(p.bg).border(1.dp, p.brandLine, shape).padding(vertical = 16.dp, horizontal = 8.dp),
        color = p.accent, fontSize = with(density) { size.toSp() }, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace,
        letterSpacing = with(density) { spacing.toSp() }, textAlign = TextAlign.Center, maxLines = 1, softWrap = false,
    )
}

/** 説明の 1 行。長い段落の代わりに、短い行を並べる。 */
@Composable
fun Bullet(text: String, mark: String? = null) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        if (mark != null) {
            Box(Modifier.padding(top = 1.dp).size(20.dp).clip(CircleShape).background(p.brandSoft).clearAndSetSemantics { }, contentAlignment = Alignment.Center) {
                // 丸の大きさが決まっているので、中の数字は端末の文字の大きさの設定で広げない。
                Text(mark, color = p.accent, fontSize = with(LocalDensity.current) { 11.5.dp.toSp() }, fontWeight = FontWeight.Bold)
            }
        } else {
            Box(Modifier.padding(top = 9.dp, start = 7.dp, end = 7.dp).size(5.dp).clip(CircleShape).background(p.accent))
        }
        Text(text, Modifier.weight(1f), color = p.muted, style = Type.sub)
    }
}

/** 区切りの見出し。小さく、薄く、字間を空ける。 */
@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier.padding(start = 4.dp).semantics { heading() }, color = LocalPalette.current.faint, style = Type.label)
}

/** 検索の欄。入力があれば、消すボタンを出す。 */
@Composable
fun SearchField(query: String, onChange: (String) -> Unit, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Row(
        modifier.fillMaxWidth().heightIn(min = 48.dp).clip(shape).background(Color(0xFF101415)).border(1.dp, p.line, shape).padding(start = 14.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Outlined.Search, null, tint = p.faint, modifier = Modifier.size(19.dp))
        Box(Modifier.weight(1f).padding(start = 9.dp, end = 6.dp)) {
            if (query.isEmpty()) Text(stringResource(R.string.search), color = p.faint, style = Type.body)
            val searchLabel = stringResource(R.string.search)
            BasicTextField(
                query, onChange, Modifier.fillMaxWidth().semantics { contentDescription = searchLabel }, singleLine = true,
                textStyle = Type.body.copy(color = p.text), cursorBrush = SolidColor(p.accent),
            )
        }
        if (query.isNotEmpty()) {
            Box(Modifier.size(40.dp).clip(CircleShape).clickable(role = Role.Button) { onChange("") }, contentAlignment = Alignment.Center) {
                Icon(Icons.Filled.Close, stringResource(R.string.clear_search), tint = p.muted, modifier = Modifier.size(18.dp))
            }
        }
    }
}

/** 指に返す小さな手応え。 */
class Haptics(private val view: View) {
    fun tick() { view.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK) }
    fun confirm() { view.performHapticFeedback(HapticFeedbackConstants.CONFIRM) }
    fun reject() { view.performHapticFeedback(HapticFeedbackConstants.REJECT) }
}

@Composable
fun rememberHaptics(): Haptics {
    val view = LocalView.current
    return remember(view) { Haptics(view) }
}

// 下から出る小さな画面（自動入力・パスキー）

/**
 * 他のアプリの上に、下から出す小さな画面。外側を押すと閉じる。
 * 窓そのものは透けていて（Theme.NoHack.Sheet）、呼び出し元の画面が後ろに見える。
 */
@Composable
fun BottomSheetFrame(onDismiss: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    val p = LocalPalette.current
    val shown = remember { MutableTransitionState(false).apply { targetState = true } }
    val shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp)
    Box(Modifier.fillMaxSize()) {
        // 外側。押すと閉じる（読み上げでは、閉じるボタンを使う）。
        Box(Modifier.fillMaxSize().clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onDismiss).clearAndSetSemantics { })
        AnimatedVisibility(
            shown, Modifier.align(Alignment.BottomCenter),
            enter = slideInVertically(tween(220)) { it / 3 } + fadeIn(tween(160)),
            exit = slideOutVertically(tween(160)) { it / 3 } + fadeOut(tween(120)),
        ) {
            Column(
                Modifier
                    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
                    .padding(top = 24.dp)
                    .widthIn(max = 560.dp)
                    .fillMaxWidth()
                    .shadow(24.dp, shape)
                    .clip(shape)
                    .background(p.bg)
                    .topGlow(260.dp, 0.7f)
                    .border(1.dp, Color.White.copy(alpha = 0.08f), shape)
                    // 自分自身への押下は、外側に渡さない。
                    .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { }
                    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom)),
            ) {
                Box(Modifier.padding(top = 10.dp).align(Alignment.CenterHorizontally).size(width = 36.dp, height = 4.dp).clip(CircleShape).background(Color.White.copy(alpha = 0.16f)))
                content()
            }
        }
    }
}

/** 小さな画面の上の帯。NoHack の印と題名、どこに対する操作かの一言、閉じるボタン。 */
@Composable
fun SheetHeader(title: String, subtitle: String?, onClose: () -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().padding(start = 20.dp, end = 8.dp, top = 10.dp, bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        BrandMark(36.dp)
        Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
            Text(title, Modifier.semantics { heading() }, color = p.text, style = Type.heading, fontWeight = FontWeight.Bold, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (subtitle != null) Text(subtitle, color = p.muted, style = Type.foot, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        Box(Modifier.size(48.dp).clip(CircleShape).clickable(role = Role.Button, onClick = onClose), contentAlignment = Alignment.Center) {
            Box(Modifier.size(32.dp).clip(CircleShape).background(p.fill).border(1.dp, p.line, CircleShape), contentAlignment = Alignment.Center) {
                Icon(Icons.Filled.Close, stringResource(R.string.close), tint = p.muted, modifier = Modifier.size(18.dp))
            }
        }
    }
}

/** 横並びの行に、残りの幅を埋める空き。 */
@Composable
fun RowScope.Fill() = Spacer(Modifier.weight(1f))
