package com.moontechnica.nohack

import android.graphics.BitmapFactory
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.graphics.toColorInt
import uniffi.mobile_core.BrandIcon

/**
 * 項目の印。同梱のサービスのロゴ → 金庫に保存したサイトのアイコン → 頭文字の箱、の順に出す。
 * どれも頭文字の箱と同じ大きさ・角の丸み。
 */
@Composable
fun ItemMark(title: String, brand: BrandIcon?, icon: ByteArray = EMPTY, size: Dp = 40.dp) {
    if (brand != null) {
        val logo = remember(brand) { BrandLogo.of(brand) }
        if (logo != null) return BrandLogoBox(logo, size)
    }
    if (icon.isNotEmpty()) {
        // コアで作り直した PNG だけが来る（取ってきたままのデータはここに来ない）。
        val bitmap = remember(icon.size, icon.contentHashCode()) {
            runCatching { BitmapFactory.decodeByteArray(icon, 0, icon.size)?.asImageBitmap() }.getOrNull()
        }
        if (bitmap != null) return SiteIconBox(bitmap, size)
    }
    LetterAvatar(title, size)
}

private val EMPTY = ByteArray(0)

/** 読み込んだロゴ（path と色）。 */
private class BrandLogo(val path: Path, val fg: Color, val bg: Color) {
    companion object {
        fun of(brand: BrandIcon): BrandLogo? = runCatching {
            BrandLogo(PathParser().parsePathString(brand.path).toPath(), hex(brand.fg), hex(brand.bg))
        }.getOrNull()

        private fun hex(value: String) = Color(value.toColorInt())
    }
}

/** 角丸の箱に、24×24 のロゴを箱の 18/32 の大きさで真ん中に描く（パソコン版と同じ割合）。 */
@Composable
private fun BrandLogoBox(logo: BrandLogo, size: Dp) {
    Canvas(Modifier.size(size).clearAndSetSemantics { }) {
        val box = this.size.minDimension
        drawRoundRect(logo.bg, cornerRadius = CornerRadius(box * 0.275f))
        val side = box * 18f / 32f
        val inset = (box - side) / 2f
        translate(inset, inset) {
            scale(side / 24f, pivot = Offset.Zero) {
                drawPath(logo.path, logo.fg)
            }
        }
    }
}

/** サイトのアイコン。暗い箱の真ん中に、箱の 22/32 の大きさで置く。 */
@Composable
private fun SiteIconBox(bitmap: ImageBitmap, size: Dp) {
    val p = LocalPalette.current
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.275f)).background(p.surface3).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        Image(bitmap, null, Modifier.size(size * 22f / 32f).clip(RoundedCornerShape(size * 4f / 32f)))
    }
}
