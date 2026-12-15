package interfaz;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.awt.image.BufferedImage;

/** Panel que muestra una imagen escalada para caber, manteniendo su proporción. */
public class PanelImagen extends JPanel {

    private BufferedImage imagen;
    private final String textoVacio;
    private final TitledBorder borde;

    // Rectángulo donde se dibujó la imagen (para saber qué píxel está bajo el mouse)
    private int dibX, dibY, dibW, dibH;

    public PanelImagen(String titulo, String textoVacio) {
        this.textoVacio = textoVacio;
        borde = BorderFactory.createTitledBorder(titulo);
        borde.setTitleFont(borde.getTitleFont() == null
            ? new Font(Font.SANS_SERIF, Font.BOLD, 12)
            : borde.getTitleFont().deriveFont(Font.BOLD));
        setBorder(BorderFactory.createCompoundBorder(borde, BorderFactory.createEmptyBorder(4, 4, 4, 4)));
        setPreferredSize(new Dimension(300, 300));
    }

    public void setImagen(BufferedImage img) {
        this.imagen = img;
        repaint();
    }

    public BufferedImage getImagen() {
        return imagen;
    }

    public void setTitulo(String titulo) {
        borde.setTitle(titulo);
        repaint();
    }

    /** Convierte una posición del mouse en coordenadas del píxel de la imagen (o null si está fuera). */
    public Point pixelEn(Point p) {
        if (imagen == null || dibW <= 0 || dibH <= 0) return null;
        if (p.x < dibX || p.y < dibY || p.x >= dibX + dibW || p.y >= dibY + dibH) return null;
        int x = (int) ((long) (p.x - dibX) * imagen.getWidth() / dibW);
        int y = (int) ((long) (p.y - dibY) * imagen.getHeight() / dibH);
        return new Point(Math.min(x, imagen.getWidth() - 1), Math.min(y, imagen.getHeight() - 1));
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Insets in = getInsets();
        int aw = getWidth() - in.left - in.right;
        int ah = getHeight() - in.top - in.bottom;
        Graphics2D g2 = (Graphics2D) g;
        g2.setColor(new Color(0x2B2B2B)); // fondo oscuro solo dentro del borde (el título queda legible)
        g2.fillRect(in.left, in.top, aw, ah);
        if (imagen == null) {
            dibW = dibH = 0;
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g2.setColor(new Color(0x9A9A9A));
            FontMetrics fm = g2.getFontMetrics();
            String[] lineas = textoVacio.split("\n");
            int y0 = in.top + ah / 2 - (lineas.length * fm.getHeight()) / 2 + fm.getAscent();
            for (int i = 0; i < lineas.length; i++) {
                g2.drawString(lineas[i], in.left + (aw - fm.stringWidth(lineas[i])) / 2, y0 + i * fm.getHeight());
            }
            return;
        }
        double escala = Math.min((double) aw / imagen.getWidth(), (double) ah / imagen.getHeight());
        dibW = Math.max(1, (int) (imagen.getWidth() * escala));
        dibH = Math.max(1, (int) (imagen.getHeight() * escala));
        dibX = in.left + (aw - dibW) / 2;
        dibY = in.top + (ah - dibH) / 2;
        // Al ampliar se usa "vecino más cercano" para ver los píxeles tal cual (útil para ver patrones de ECB)
        g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION,
            escala < 1 ? RenderingHints.VALUE_INTERPOLATION_BILINEAR
                       : RenderingHints.VALUE_INTERPOLATION_NEAREST_NEIGHBOR);
        g2.drawImage(imagen, dibX, dibY, dibW, dibH, null);
    }
}
