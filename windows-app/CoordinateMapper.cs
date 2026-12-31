namespace Custroll.Windows;

public sealed record ScreenshotMeta(
    int ScreenW,
    int ScreenH,
    int SourceW,
    int SourceH,
    int ImageW,
    int ImageH,
    int RegionOffsetX = 0,
    int RegionOffsetY = 0);

public readonly record struct ResolvedTapPoint(int X, int Y, string UsedCoordSpace);

public static class CoordinateMapper
{
    public static int ChooseGridStep(int spanPx) => spanPx switch
    {
        <= 450 => 50,
        <= 900 => 100,
        <= 1800 => 200,
        _ => 250
    };

    public static ResolvedTapPoint? ResolveTapCoordinates(
        double rawX,
        double rawY,
        string? coordSpace,
        int screenW,
        int screenH,
        ScreenshotMeta? lastShot)
    {
        if (double.IsNaN(rawX) || double.IsNaN(rawY) || rawX < 0 || rawY < 0)
            return null;

        int sw = Math.Max(2, screenW);
        int sh = Math.Max(2, screenH);
        var mode = (coordSpace ?? "").Trim().ToLowerInvariant();

        double outX = rawX;
        double outY = rawY;
        string used = "raw";

        if (mode is "normalized" or "norm")
        {
            used = "normalized";
            if (rawX <= 1.0 && rawY <= 1.0)
            {
                outX = rawX * sw;
                outY = rawY * sh;
            }
            else
            {
                outX = (rawX / 1000.0) * sw;
                outY = (rawY / 1000.0) * sh;
            }
        }
        else if (mode is "image" or "screenshot")
        {
            used = "image";
            if (lastShot != null && lastShot.ImageW > 0 && lastShot.ImageH > 0)
            {
                double scaleX = (double)lastShot.SourceW / lastShot.ImageW;
                double scaleY = (double)lastShot.SourceH / lastShot.ImageH;
                outX = lastShot.RegionOffsetX + rawX * scaleX;
                outY = lastShot.RegionOffsetY + rawY * scaleY;
            }
        }
        else if (rawX > 0.0 && rawX <= 1.0 && rawY > 0.0 && rawY <= 1.0)
        {
            used = "normalized_auto";
            outX = rawX * sw;
            outY = rawY * sh;
        }

        int clampedX = Math.Clamp((int)Math.Round(outX), 1, sw - 2);
        int clampedY = Math.Clamp((int)Math.Round(outY), 1, sh - 2);
        return new ResolvedTapPoint(clampedX, clampedY, used);
    }
}
