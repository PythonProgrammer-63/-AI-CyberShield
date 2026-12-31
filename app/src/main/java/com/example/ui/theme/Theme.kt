package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val CyberDarkScheme = darkColorScheme(
    primary = SignalEmerald,
    onPrimary = OnEmerald,
    primaryContainer = CyberSurfaceElevated,
    onPrimaryContainer = SignalEmerald,
    secondary = CyberSky,
    onSecondary = OnEmerald,
    secondaryContainer = CyberSurfaceElevated,
    onSecondaryContainer = CyberSky,
    tertiary = CyberWarning,
    background = CyberBg,
    onBackground = TextPrimary,
    surface = CyberSurface,
    onSurface = TextPrimary,
    surfaceVariant = CyberSurfaceElevated,
    onSurfaceVariant = TextSecondary,
    outline = CyberOutline,
    error = CyberDanger,
    onError = TextPrimary,
)

private val CyberOledScheme = CyberDarkScheme.copy(
    background = CyberOledBg,
    surface = CyberOledSurface,
)

private val CyberShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(20.dp),
)

@Composable
fun CyberShieldTheme(
    oledMode: Boolean = false,
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (oledMode) CyberOledScheme else CyberDarkScheme,
        typography = Typography,
        shapes = CyberShapes,
        content = content,
    )
}
