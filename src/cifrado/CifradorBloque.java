package cifrado;

/**
 * Interfaz común para un cifrador de bloque.
 * Cifra o descifra UN SOLO bloque de tamaño fijo.
 * Los modos de operación (ECB, CBC, CFB) se construyen encima de esto.
 */
public interface CifradorBloque {

    /** Tamaño del bloque en bytes (AES = 16, DES = 8, Hill = n). */
    int tamanoBloque();

    /** Cifra un bloque: lee de entrada[inOff..], escribe en salida[outOff..]. */
    void cifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff);

    /** Descifra un bloque: lee de entrada[inOff..], escribe en salida[outOff..]. */
    void descifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff);

    /** Nombre para mostrar. */
    String nombre();
}
