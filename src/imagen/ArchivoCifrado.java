package imagen;

import java.io.*;

/**
 * Datos cifrados de una imagen, listos para exportarse a un archivo .cif.
 *
 * Además de los bytes cifrados se guarda la información necesaria para
 * reconstruir la imagen al descifrar (dimensiones, algoritmo, modo, IV) y
 * el SHA-256 de la imagen original, para comprobar al final que la imagen
 * recuperada es idéntica. La LLAVE NO SE GUARDA aquí (debe mantenerse secreta).
 *
 * Formato del archivo (binario):
 *   "IMGCIF" | versión | algoritmo | parámetro | modo | ancho | alto |
 *   longitud original | IV | SHA-256 original | datos cifrados
 */
public record ArchivoCifrado(
        String algoritmo,       // "AES", "DES", "Hill" o "RSA"
        int parametro,          // AES: bits de llave · Hill: n · RSA: bits de n · DES: 64
        String modo,            // "ECB", "CBC", "CFB" o "-" (RSA)
        int ancho,
        int alto,
        int longitudOriginal,   // bytes RGB de la imagen original
        byte[] iv,              // vacío si el modo no usa IV
        byte[] hashOriginal,    // SHA-256 de los bytes RGB originales
        byte[] datos) {         // bytes cifrados

    private static final String MAGICO = "IMGCIF";
    private static final int VERSION = 1;

    public void guardar(File archivo) throws IOException {
        try (DataOutputStream out = new DataOutputStream(
                new BufferedOutputStream(new FileOutputStream(archivo)))) {
            out.writeUTF(MAGICO);
            out.writeInt(VERSION);
            out.writeUTF(algoritmo);
            out.writeInt(parametro);
            out.writeUTF(modo);
            out.writeInt(ancho);
            out.writeInt(alto);
            out.writeInt(longitudOriginal);
            escribirBytes(out, iv);
            escribirBytes(out, hashOriginal);
            escribirBytes(out, datos);
        }
    }

    public static ArchivoCifrado leer(File archivo) throws IOException {
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(new FileInputStream(archivo)))) {
            String magico;
            try {
                magico = in.readUTF();
            } catch (IOException e) {
                throw new IOException("No es un archivo de datos cifrados (.cif) válido.");
            }
            if (!MAGICO.equals(magico)) throw new IOException("No es un archivo de datos cifrados (.cif) válido.");
            int version = in.readInt();
            if (version != VERSION) throw new IOException("Versión de archivo no soportada: " + version);
            return new ArchivoCifrado(in.readUTF(), in.readInt(), in.readUTF(), in.readInt(), in.readInt(),
                in.readInt(), leerBytes(in), leerBytes(in), leerBytes(in));
        }
    }

    private static void escribirBytes(DataOutputStream out, byte[] b) throws IOException {
        byte[] v = b == null ? new byte[0] : b;
        out.writeInt(v.length);
        out.write(v);
    }

    private static byte[] leerBytes(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > 1_000_000_000) throw new IOException("Archivo dañado.");
        byte[] b = new byte[n];
        in.readFully(b);
        return b;
    }

    /** Ej. "AES-256 / CBC", "Hill 3x3 / ECB", "RSA-1024". */
    public String descripcion() {
        return descripcion(algoritmo, parametro, modo);
    }

    public static String descripcion(String algoritmo, int parametro, String modo) {
        String alg = switch (algoritmo) {
            case "AES" -> "AES-" + parametro;
            case "Hill" -> "Hill " + parametro + "x" + parametro;
            case "RSA" -> "RSA-" + parametro;
            default -> algoritmo;
        };
        return "RSA".equals(algoritmo) ? alg : alg + " / " + modo;
    }
}
