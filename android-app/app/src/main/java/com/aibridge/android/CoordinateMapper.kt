package com.aibridge.android

import kotlin.math.roundToInt

data class ScreenshotMeta(
    val screenW: Int,
    val screenH: Int,
    val sourceW: Int,
    val sourceH: Int,
    val imageW: Int,
    val imageH: Int,
    val regionOffsetX: Int = 0,
    val regionOffsetY: Int = 0,
    val capturedAtMs: Long = System.currentTimeMillis()
)

data class ResolvedTapPoint(
    val x: Float,
    val y: Float,
    val usedCoordSpace: String
)

object CoordinateMapper {

    fun chooseGridStep(spanPx: Int): Int {
        return when {
            spanPx <= 450 -> 50
            spanPx <= 900 -> 100
            spanPx <= 1800 -> 200
            else -> 250
        }
    }

    fun resolveTapCoordinates(
        rawX: Double,
        rawY: Double,
        coordSpace: String,
        screenW: Int,
        screenH: Int,
        lastShot: ScreenshotMeta?
    ): ResolvedTapPoint? {
        if (rawX.isNaN() || rawY.isNaN() || rawX < 0.0 || rawY < 0.0) return null
        val sw = screenW.coerceAtLeast(2)
        val sh = screenH.coerceAtLeast(2)
        val mode = coordSpace.trim().lowercase()

        var outX = rawX
        var outY = rawY
        var usedSpace = "raw"

        when {
            mode == "normalized" || mode == "norm" -> {
                usedSpace = "normalized"
                if (rawX <= 1.0 && rawY <= 1.0) {
                    outX = rawX * sw.toDouble()
                    outY = rawY * sh.toDouble()
                } else {
                    outX = (rawX / 1000.0) * sw.toDouble()
                    outY = (rawY / 1000.0) * sh.toDouble()
                }
            }
            mode == "image" || mode == "screenshot" -> {
                usedSpace = "image"
                if (lastShot != null && lastShot.imageW > 0 && lastShot.imageH > 0) {
                    val scaleX = lastShot.sourceW.toDouble() / lastShot.imageW.toDouble()
                    val scaleY = lastShot.sourceH.toDouble() / lastShot.imageH.toDouble()
                    outX = lastShot.regionOffsetX.toDouble() + rawX * scaleX
                    outY = lastShot.regionOffsetY.toDouble() + rawY * scaleY
                }
            }
            else -> {
                // Auto-detect fractional normalized coordinates (e.g. 0.5, 0.75) when caller didn't set coord_space
                if (rawX > 0.0 && rawX <= 1.0 && rawY > 0.0 && rawY <= 1.0) {
                    usedSpace = "normalized_auto"
                    outX = rawX * sw.toDouble()
                    outY = rawY * sh.toDouble()
                }
            }
        }

        // Clamp strictly inside physical screen bounds so Android dispatchGesture never rejects edge coords
        val clampedX = outX.roundToInt().coerceIn(1, sw - 2).toFloat()
        val clampedY = outY.roundToInt().coerceIn(1, sh - 2).toFloat()
        return ResolvedTapPoint(clampedX, clampedY, usedSpace)
    }
}
