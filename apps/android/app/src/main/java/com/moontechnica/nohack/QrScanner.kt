package com.moontechnica.nohack

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.outlined.NoPhotography
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import uniffi.mobile_core.totpPreview
import java.util.concurrent.Executors

/**
 * QR の読み取り。既定は 2FA の QR（otpauth://）。`accepts` が通したものだけを `onScan` に渡す。
 * 読み取りは端末の中だけで行う（画像は外へ送らない）。
 */
@Composable
fun QrScannerScreen(
    onScan: (String) -> Unit,
    cancel: () -> Unit,
    accepts: (String) -> Boolean = { runCatching { totpPreview(it) }.isSuccess },
    title: String = stringResource(R.string.scan_qr),
    hint: String = stringResource(R.string.qr_hint_2fa),
    wrongHint: String = stringResource(R.string.qr_wrong_2fa),
) {
    val context = LocalContext.current
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    var asked by remember { mutableStateOf(false) }
    var wrong by remember { mutableStateOf(false) }
    var done by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        granted = it
        asked = true
    }
    LaunchedEffect(Unit) { if (!granted) ask.launch(Manifest.permission.CAMERA) }
    BackHandler(onBack = cancel)

    val haptics = rememberHaptics()
    val onText by rememberUpdatedState { text: String ->
        if (!done) {
            if (accepts(text)) {
                done = true
                haptics.confirm()
                onScan(text)
            } else {
                if (!wrong) haptics.reject()
                wrong = true
            }
        }
    }

    // カメラの上は、端末の明暗の設定によらず、いつも暗い色で組む。
    CompositionLocalProvider(LocalPalette provides DarkPalette) {
    Box(Modifier.fillMaxSize().background(DarkPalette.bg)) {
        if (granted) {
            CameraPreview { text -> onText(text) }
            // 明るい映像の上でも題名と案内が読めるように、上下を少し暗くする。
            Box(Modifier.align(Alignment.TopCenter).fillMaxWidth().height(160.dp).background(Brush.verticalGradient(listOf(Color.Black.copy(alpha = 0.55f), Color.Transparent))))
            Box(Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(200.dp).background(Brush.verticalGradient(listOf(Color.Transparent, Color.Black.copy(alpha = 0.55f)))))
            Box(
                Modifier.align(Alignment.Center).size(248.dp)
                    .border(3.dp, if (wrong) DarkPalette.danger else DarkPalette.accent, RoundedCornerShape(26.dp)),
            )
        }
        Column(Modifier.fillMaxSize().safeDrawingPadding().padding(horizontal = 8.dp, vertical = 4.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Box(Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                Box(Modifier.align(Alignment.CenterStart)) { BarButton(Icons.Filled.Close, stringResource(R.string.close), Color.White, cancel) }
                Text(title, Modifier.align(Alignment.Center).padding(horizontal = 56.dp), color = Color.White, style = Type.heading, textAlign = TextAlign.Center)
            }
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                if (!granted && asked) {
                    Column(Modifier.padding(horizontal = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        IconBadge(Icons.Outlined.NoPhotography, DarkPalette.muted)
                        Text(stringResource(R.string.camera_unavailable), Modifier.padding(top = 18.dp), color = Color.White, style = Type.heading)
                        Text(stringResource(R.string.camera_allow), Modifier.padding(top = 6.dp), color = Color.White.copy(alpha = 0.7f), style = Type.sub, textAlign = TextAlign.Center)
                        SecondaryButton(stringResource(R.string.open_settings), Modifier.padding(top = 22.dp).widthIn(max = 220.dp)) {
                            context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)))
                        }
                    }
                }
            }
            if (granted) {
                Text(
                    if (wrong) wrongHint else hint,
                    Modifier.padding(start = 16.dp, end = 16.dp, bottom = 24.dp).clip(RoundedCornerShape(14.dp)).background(DarkPalette.bg.copy(alpha = 0.78f))
                        .border(1.dp, if (wrong) DarkPalette.danger.copy(alpha = 0.45f) else Color.White.copy(alpha = 0.08f), RoundedCornerShape(14.dp)).padding(horizontal = 16.dp, vertical = 12.dp),
                    color = if (wrong) Color(0xFFFFB4AE) else Color.White, style = Type.foot, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center,
                )
            }
        }
    }
    }
}

@Composable
private fun CameraPreview(onText: (String) -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    val main = remember { ContextCompat.getMainExecutor(context) }
    val view = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }

    DisposableEffect(owner) {
        val future = ProcessCameraProvider.getInstance(context)
        future.addListener({
            runCatching {
                val provider = future.get()
                val preview = Preview.Builder().build().also { it.surfaceProvider = view.surfaceProvider }
                val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                analysis.setAnalyzer(executor) { image -> readQr(image)?.let { text -> main.execute { onText(text) } } }
                provider.unbindAll()
                provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            }
        }, main)
        onDispose {
            runCatching { future.get().unbindAll() }
            executor.shutdown()
        }
    }
    AndroidView({ view }, Modifier.fillMaxSize())
}

private val qrHints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)

/** 1 枚の画像から QR を読む。明るさの面（Y）だけを使う。 */
private fun readQr(image: ImageProxy): String? {
    try {
        val plane = image.planes[0]
        val width = image.width
        val height = image.height
        val stride = plane.rowStride
        val buffer = plane.buffer
        val data = ByteArray(width * height)
        for (y in 0 until height) {
            buffer.position(y * stride)
            buffer.get(data, y * width, minOf(width, buffer.remaining()))
        }
        val source = PlanarYUVLuminanceSource(data, width, height, 0, 0, width, height, false)
        val reader = QRCodeReader()
        return runCatching { reader.decode(BinaryBitmap(HybridBinarizer(source)), qrHints).text }
            .recoverCatching { reader.reset(); reader.decode(BinaryBitmap(HybridBinarizer(source.invert())), qrHints).text }
            .getOrNull()
    } catch (e: Exception) {
        return null
    } finally {
        image.close()
    }
}
