package motor;

import cifrado.*;
import cifrado.ModosOperacion.Modo;
import imagen.ArchivoCifrado;
import util.Hash;

/**
 * Motor de procesamiento: une los algoritmos con los modos de operación.
 * La interfaz gráfica solo llama a cifrar() y descifrar(); no sabe nada
 * de cómo funciona cada algoritmo.
 *
 *   bytes RGB --(algoritmo + modo + llave)--> bytes cifrados (ArchivoCifrado)
 *   bytes cifrados --(misma configuración)--> bytes RGB recuperados
 */
public final class MotorCriptografico {

    public enum Algoritmo {
        HILL("Hill", "Clásico"),
        DES("DES", "Simétrico"),
        AES("AES", "Simétrico"),
        RSA("RSA", "Asimétrico");

        public final String nombre;
        public final String tipo;

        Algoritmo(String nombre, String tipo) {
            this.nombre = nombre;
            this.tipo = tipo;
        }

        public boolean usaModos() {
            return this != RSA;
        }

        @Override
        public String toString() {
            return nombre + "  (" + tipo.toLowerCase() + ")";
        }

        public static Algoritmo deNombre(String n) {
            for (Algoritmo a : values()) if (a.nombre.equalsIgnoreCase(n)) return a;
            throw new IllegalArgumentException("Algoritmo desconocido: " + n);
        }
    }

    /**
     * Todo lo necesario para cifrar o descifrar.
     * Según el algoritmo se usan unos campos u otros:
     *  - AES/DES: llave (+ iv si el modo no es ECB)
     *  - Hill: matrizHill (+ iv)
     *  - RSA: llavesRSA
     */
    public record Parametros(Algoritmo algoritmo, Modo modo, byte[] llave, byte[] iv,
                             int[][] matrizHill, CifradorRSA.Llaves llavesRSA) {}

    private MotorCriptografico() {}

    /** Crea el cifrador de bloque (AES, DES o Hill) con su llave. */
    public static CifradorBloque crearCifradorBloque(Parametros p) {
        return switch (p.algoritmo()) {
            case AES -> new CifradorAES(p.llave());
            case DES -> new CifradorDES(p.llave());
            case HILL -> new CifradorHill(p.matrizHill());
            case RSA -> throw new IllegalArgumentException("RSA no es un cifrador de bloque simétrico.");
        };
    }

    /** Tamaño del bloque (y del IV) para la configuración dada. */
    public static int tamanoBloque(Algoritmo alg, int tamHill) {
        return switch (alg) {
            case AES -> 16;
            case DES -> 8;
            case HILL -> tamHill;
            case RSA -> 0;
        };
    }

    public static ArchivoCifrado cifrar(byte[] rgb, int ancho, int alto, Parametros p) {
        byte[] hash = Hash.sha256(rgb);
        if (p.algoritmo() == Algoritmo.RSA) {
            CifradorRSA.validar(p.llavesRSA(), false);
            byte[] datos = CifradorRSA.cifrar(rgb, p.llavesRSA());
            return new ArchivoCifrado("RSA", p.llavesRSA().bits(), "-", ancho, alto,
                rgb.length, new byte[0], hash, datos);
        }
        CifradorBloque c = crearCifradorBloque(p);
        byte[] iv = p.modo() == Modo.ECB ? new byte[0] : p.iv();
        byte[] datos = ModosOperacion.cifrar(rgb, c, p.modo(), iv);
        return new ArchivoCifrado(p.algoritmo().nombre, parametro(p), p.modo().name(),
            ancho, alto, rgb.length, iv, hash, datos);
    }

    public static byte[] descifrar(ArchivoCifrado a, Parametros p) {
        if (p.algoritmo() == Algoritmo.RSA) {
            CifradorRSA.validar(p.llavesRSA(), true);
            return CifradorRSA.descifrar(a.datos(), a.longitudOriginal(), p.llavesRSA());
        }
        CifradorBloque c = crearCifradorBloque(p);
        byte[] iv = p.modo() == Modo.ECB ? new byte[0] : p.iv();
        return ModosOperacion.descifrar(a.datos(), c, p.modo(), iv);
    }

    /** Parámetro que se guarda en el archivo: bits de llave AES, tamaño n de Hill, etc. */
    public static int parametro(Parametros p) {
        return switch (p.algoritmo()) {
            case AES -> p.llave().length * 8;
            case DES -> 64;
            case HILL -> p.matrizHill().length;
            case RSA -> p.llavesRSA().bits();
        };
    }
}
