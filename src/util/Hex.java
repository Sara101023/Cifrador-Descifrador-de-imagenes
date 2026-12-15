package util;

/** Conversión entre arreglos de bytes y texto hexadecimal (ej. {0x1F, 0xA0} <-> "1FA0"). */
public final class Hex {

    private static final char[] DIGITOS = "0123456789ABCDEF".toCharArray();

    private Hex() {}

    public static String aHex(byte[] datos) {
        if (datos == null) return "";
        char[] r = new char[datos.length * 2];
        for (int i = 0; i < datos.length; i++) {
            int v = datos[i] & 0xFF;
            r[2 * i] = DIGITOS[v >>> 4];
            r[2 * i + 1] = DIGITOS[v & 0x0F];
        }
        return new String(r);
    }

    /** Convierte hexadecimal a bytes. Ignora espacios, ':' y '-'. */
    public static byte[] deHex(String texto) {
        String s = texto.replaceAll("[\\s:\\-]", "");
        if (s.length() % 2 != 0) {
            throw new IllegalArgumentException("El texto hexadecimal debe tener un número par de dígitos.");
        }
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++) {
            int alto = Character.digit(s.charAt(2 * i), 16);
            int bajo = Character.digit(s.charAt(2 * i + 1), 16);
            if (alto < 0 || bajo < 0) {
                throw new IllegalArgumentException("Carácter no hexadecimal en: '"
                    + s.substring(2 * i, 2 * i + 2) + "'. Solo se permiten 0-9 y A-F.");
            }
            r[i] = (byte) ((alto << 4) | bajo);
        }
        return r;
    }
}
