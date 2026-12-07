import QtQuick
import QtQuick.Shapes
import qs.Commons
import qs.Commons as Commons

Item {
  id: root

  property real iconSize: Style.font.icon
  readonly property real aspectRatio: 1.0
  property real artworkScale: 0.94
  property color color: Commons.Color.foreground

  width: iconSize * aspectRatio
  height: iconSize
  implicitWidth: iconSize * aspectRatio
  implicitHeight: iconSize

  // Crisp diagonal keychain silhouette drawn with 4x MSAA to match Omarchy's first-party bar icons.
  Shape {
    anchors.fill: parent
    antialiasing: true
    layer.enabled: true
    layer.samples: 4
    scale: root.artworkScale

    // Key ring bow (outer ring, stroked cleanly so the keyhole stays transparent)
    ShapePath {
      fillColor: "transparent"
      strokeColor: root.color
      strokeWidth: Math.max(1.6, root.width * 0.135)
      capStyle: ShapePath.RoundCap
      joinStyle: ShapePath.RoundJoin

      PathAngleArc {
        centerX: root.width * 0.34
        centerY: root.height * 0.34
        radiusX: root.width * 0.21
        radiusY: root.height * 0.21
        startAngle: 0
        sweepAngle: 360
      }
    }

    // Diagonal shaft + two clean key teeth
    ShapePath {
      fillColor: "transparent"
      strokeColor: root.color
      strokeWidth: Math.max(1.6, root.width * 0.135)
      capStyle: ShapePath.RoundCap
      joinStyle: ShapePath.RoundJoin

      startX: root.width * 0.49
      startY: root.height * 0.49
      PathLine { x: root.width * 0.86; y: root.height * 0.86 }
    }

    ShapePath {
      fillColor: "transparent"
      strokeColor: root.color
      strokeWidth: Math.max(1.5, root.width * 0.125)
      capStyle: ShapePath.RoundCap
      joinStyle: ShapePath.RoundJoin

      startX: root.width * 0.68
      startY: root.height * 0.68
      PathLine { x: root.width * 0.81; y: root.height * 0.55 }
    }

    ShapePath {
      fillColor: "transparent"
      strokeColor: root.color
      strokeWidth: Math.max(1.5, root.width * 0.125)
      capStyle: ShapePath.RoundCap
      joinStyle: ShapePath.RoundJoin

      startX: root.width * 0.78
      startY: root.height * 0.78
      PathLine { x: root.width * 0.89; y: root.height * 0.67 }
    }
  }
}
