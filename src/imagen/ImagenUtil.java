package imagen;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.util.Iterator;

/**
 * Lectura de imágenes y conversión imagen <-> secuencia de bytes.
 *
 * Cada píxel tiene 3 componentes: Rojo, Verde y Azul (RGB), cada uno de
 * 0 a 255 (1 byte). La imagen se recorre fila por fila, de izquierda a
 * derecha, y se obtiene la secuencia:  R G B  R G B  R G B ...
 *
 * Solo se cifran estos bytes de PÍXELES, no el encabezado del archivo,
 * para que el resultado cifrado se pueda ver como imagen.
 */
public final class ImagenUtil {

    private ImagenUtil() {}

    /** Datos de una imagen leída desde disco. */
    public record ImagenCargada(File archivo, String formato, BufferedImage imagen, long tamanoArchivo) {
        public int ancho() { return imagen.getWidth(); }
        public int alto()  { return imagen.getHeight(); }
    }

    /** Lee BMP, PNG, JPG/JPEG (y GIF). Devuelve también el formato real y el tamaño en bytes. */
    public static ImagenCargada leer(File archivo) throws IOException {
        String formato = "desconocido";
        try (ImageInputStream in = ImageIO.createImageInputStream(archivo)) {
            if (in == null) throw new IOException("No se pudo abrir el archivo.");
            Iterator<ImageReader> lectores = ImageIO.getImageReaders(in);
            if (!lectores.hasNext()) {
                throw new IOException("Formato no soportado. Usa BMP, PNG, JPG o JPEG.");
            }
            ImageReader lector = lectores.next();
            formato = lector.getFormatName().toUpperCase();
            lector.dispose();
        }
        BufferedImage img = ImageIO.read(archivo);
        if (img == null) throw new IOException("No se pudo decodificar la imagen.");
        return new ImagenCargada(archivo, formato, img, archivo.length());
    }

    /** Componentes RGB de un píxel: {R, G, B}. */
    public static int[] rgb(BufferedImage img, int x, int y) {
        int p = img.getRGB(x, y);
        return new int[]{(p >> 16) & 0xFF, (p >> 8) & 0xFF, p & 0xFF};
    }

    /** Convierte la imagen en la secuencia de bytes R,G,B de cada píxel. */
    public static byte[] aBytes(BufferedImage img) {
        int w = img.getWidth(), h = img.getHeight();
        int[] pixeles = img.getRGB(0, 0, w, h, null, 0, w);
        byte[] datos = new byte[w * h * 3];
        int k = 0;
        for (int p : pixeles) {
            datos[k++] = (byte) (p >> 16); // R
            datos[k++] = (byte) (p >> 8);  // G
            datos[k++] = (byte) p;         // B
        }
        return datos;
    }

    /**
     * Reconstruye una imagen RGB con los bytes dados. Si hay más bytes de
     * los que caben (RSA produce datos más grandes) se usan solo los primeros;
     * si hay menos, el resto queda negro.
     */
    public static BufferedImage deBytes(byte[] datos, int w, int h) {
        int[] pixeles = new int[w * h];
        for (int i = 0, k = 0; i < pixeles.length; i++, k += 3) {
            int r = k < datos.length ? datos[k] & 0xFF : 0;
            int g = k + 1 < datos.length ? datos[k + 1] & 0xFF : 0;
            int b = k + 2 < datos.length ? datos[k + 2] & 0xFF : 0;
            pixeles[i] = (r << 16) | (g << 8) | b;
        }
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        img.setRGB(0, 0, w, h, pixeles, 0, w);
        return img;
    }

    /** Cuenta cuántos píxeles son distintos entre dos secuencias RGB. */
    public static int pixelesDiferentes(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length) / 3;
        int dif = 0;
        for (int i = 0; i < n; i++) {
            int k = i * 3;
            if (a[k] != b[k] || a[k + 1] != b[k + 1] || a[k + 2] != b[k + 2]) dif++;
        }
        return dif + Math.abs(a.length - b.length) / 3;
    }

    /**
     * Imagen de diferencias: negro donde los píxeles son iguales y rojo
     * donde son distintos. Sirve para VER qué tanto difieren dos imágenes.
     */
    public static BufferedImage mapaDiferencias(byte[] a, byte[] b, int w, int h) {
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        int[] px = new int[w * h];
        for (int i = 0; i < px.length; i++) {
            int k = i * 3;
            boolean igual = k + 2 < a.length && k + 2 < b.length
                && a[k] == b[k] && a[k + 1] == b[k + 1] && a[k + 2] == b[k + 2];
            px[i] = igual ? 0x000000 : 0xFF3030;
        }
        img.setRGB(0, 0, w, h, px, 0, w);
        return img;
    }

    /** Guarda en PNG o BMP (formatos sin pérdida). */
    public static void guardar(BufferedImage img, File archivo) throws IOException {
        String nombre = archivo.getName().toLowerCase();
        String formato = nombre.endsWith(".bmp") ? "bmp" : "png";
        if (!ImageIO.write(img, formato, archivo)) {
            throw new IOException("No hay escritor para el formato " + formato);
        }
    }
}
