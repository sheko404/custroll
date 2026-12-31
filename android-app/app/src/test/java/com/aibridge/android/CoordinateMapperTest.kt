package com.aibridge.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class CoordinateMapperTest {

    @Test
    fun mapsRawImageAndNormalizedCoordinatesAccurately() {
        val shot = ScreenshotMeta(
            screenW = 1080,
            screenH = 2400,
            sourceW = 1080,
            sourceH = 2400,
            imageW = 540,
            imageH = 1200,
            regionOffsetX = 0,
            regionOffsetY = 0
        )

        // Raw coordinates clamped cleanly at edges
        val edge = CoordinateMapper.resolveTapCoordinates(1080.0, 2400.0, "raw", 1080, 2400, shot)
        assertNotNull(edge)
        assertEquals(1078f, edge!!.x, 0.01f)
        assertEquals(2398f, edge.y, 0.01f)

        // Image space (540x1200 screenshot -> 1080x2400 device)
        val imgPt = CoordinateMapper.resolveTapCoordinates(270.0, 600.0, "image", 1080, 2400, shot)
        assertNotNull(imgPt)
        assertEquals(540f, imgPt!!.x, 0.01f)
        assertEquals(1200f, imgPt.y, 0.01f)

        // Cropped region image space
        val cropShot = ScreenshotMeta(
            screenW = 1080,
            screenH = 2400,
            sourceW = 400,
            sourceH = 400,
            imageW = 200,
            imageH = 200,
            regionOffsetX = 300,
            regionOffsetY = 800
        )
        val cropPt = CoordinateMapper.resolveTapCoordinates(100.0, 50.0, "screenshot", 1080, 2400, cropShot)
        assertNotNull(cropPt)
        assertEquals(500f, cropPt!!.x, 0.01f)
        assertEquals(900f, cropPt.y, 0.01f)

        // Normalized 0..1000
        val norm1000 = CoordinateMapper.resolveTapCoordinates(500.0, 250.0, "normalized", 1080, 2400, shot)
        assertNotNull(norm1000)
        assertEquals(540f, norm1000!!.x, 0.01f)
        assertEquals(600f, norm1000.y, 0.01f)

        // Auto-detected fractional 0..1
        val normFrac = CoordinateMapper.resolveTapCoordinates(0.5, 0.5, "raw", 1080, 2400, shot)
        assertNotNull(normFrac)
        assertEquals(540f, normFrac!!.x, 0.01f)
        assertEquals(1200f, normFrac.y, 0.01f)
        assertEquals("normalized_auto", normFrac.usedCoordSpace)

        // Negative invalid rejected
        assertNull(CoordinateMapper.resolveTapCoordinates(-1.0, 100.0, "raw", 1080, 2400, shot))
    }

    @Test
    fun gridStepScalesSensiblyWithViewport() {
        assertEquals(50, CoordinateMapper.chooseGridStep(400))
        assertEquals(100, CoordinateMapper.chooseGridStep(720))
        assertEquals(200, CoordinateMapper.chooseGridStep(1080))
        assertEquals(250, CoordinateMapper.chooseGridStep(1920))
    }
}
