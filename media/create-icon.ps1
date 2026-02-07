Add-Type -AssemblyName System.Drawing

$bitmap = New-Object System.Drawing.Bitmap(128, 128)
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
$graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$graphics.Clear([System.Drawing.Color]::Transparent)

# Blue shield
$blueBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 0, 120, 212))
$bluePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 0, 100, 180), 4)

$shieldPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$points = @(
    [System.Drawing.Point]::new(64, 20),
    [System.Drawing.Point]::new(110, 40),
    [System.Drawing.Point]::new(110, 75),
    [System.Drawing.Point]::new(64, 108),
    [System.Drawing.Point]::new(18, 75),
    [System.Drawing.Point]::new(18, 40)
)
$shieldPath.AddPolygon($points)
$graphics.FillPath($blueBrush, $shieldPath)
$graphics.DrawPath($bluePen, $shieldPath)

# White checkmark
$whitePen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 8)
$whitePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$whitePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$graphics.DrawLine($whitePen, 42, 64, 56, 78)
$graphics.DrawLine($whitePen, 56, 78, 86, 48)

$bitmap.Save("$PSScriptRoot\security-icon.png", [System.Drawing.Imaging.ImageFormat]::Png)
$graphics.Dispose()
$bitmap.Dispose()

Write-Host "Created security-icon.png successfully!"
