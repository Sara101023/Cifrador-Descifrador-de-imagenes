package cifrado;

/**
 * Modos de operación implementados a mano sobre cualquier CifradorBloque.
 *
 * Notación:  E = cifrar bloque,  D = descifrar bloque,  ^ = XOR
 *
 *  ECB:  C_i = E(P_i)                     P_i = D(C_i)
 *  CBC:  C_i = E(P_i ^ C_{i-1}), C_0 = IV  P_i = D(C_i) ^ C_{i-1}
 *  CFB:  C_i = P_i ^ E(C_{i-1}), C_0 = IV  P_i = C_i ^ E(C_{i-1})
 *
 * Sobre el último bloque incompleto (cuando los datos no son múltiplo
 * del tamaño de bloque):
 *  - En ECB y CBC los bytes sobrantes (menos de un bloque) se dejan
 *    sin cifrar, para que la imagen conserve exactamente su tamaño
 *    (si se rellenara, la imagen tendría más píxeles de los que caben).
 *  - En CFB no hay problema: es un modo "de flujo", el último bloque
 *    parcial se cifra con XOR de los primeros bytes de E(C_{i-1}).
 */
public final class ModosOperacion {

    public enum Modo { ECB, CBC, CFB }

    private ModosOperacion() {}

    public static byte[] cifrar(byte[] datos, CifradorBloque c, Modo modo, byte[] iv) {
        switch (modo) {
            case ECB: return ecb(datos, c, true);
            case CBC: return cbcCifrar(datos, c, iv);
            case CFB: return cfb(datos, c, iv, true);
            default: throw new IllegalArgumentException("Modo desconocido");
        }
    }

    public static byte[] descifrar(byte[] datos, CifradorBloque c, Modo modo, byte[] iv) {
        switch (modo) {
            case ECB: return ecb(datos, c, false);
            case CBC: return cbcDescifrar(datos, c, iv);
            case CFB: return cfb(datos, c, iv, false);
            default: throw new IllegalArgumentException("Modo desconocido");
        }
    }

    // ------------------------------------------------------------------ ECB
    private static byte[] ecb(byte[] datos, CifradorBloque c, boolean cifrar) {
        int b = c.tamanoBloque();
        byte[] salida = datos.clone();
        int completos = datos.length / b;
        for (int i = 0; i < completos; i++) {
            int off = i * b;
            if (cifrar) c.cifrarBloque(datos, off, salida, off);
            else        c.descifrarBloque(datos, off, salida, off);
        }
        return salida;
    }

    // ------------------------------------------------------------------ CBC
    private static byte[] cbcCifrar(byte[] datos, CifradorBloque c, byte[] iv) {
        int b = c.tamanoBloque();
        validarIV(iv, b);
        byte[] salida = datos.clone();
        byte[] anterior = iv.clone();          // C_{i-1}
        byte[] tmp = new byte[b];
        int completos = datos.length / b;
        for (int i = 0; i < completos; i++) {
            int off = i * b;
            for (int j = 0; j < b; j++) tmp[j] = (byte) (datos[off + j] ^ anterior[j]); // P_i ^ C_{i-1}
            c.cifrarBloque(tmp, 0, salida, off);                                         // C_i = E(...)
            System.arraycopy(salida, off, anterior, 0, b);
        }
        return salida;
    }

    private static byte[] cbcDescifrar(byte[] datos, CifradorBloque c, byte[] iv) {
        int b = c.tamanoBloque();
        validarIV(iv, b);
        byte[] salida = datos.clone();
        byte[] anterior = iv.clone();          // C_{i-1}
        byte[] tmp = new byte[b];
        int completos = datos.length / b;
        for (int i = 0; i < completos; i++) {
            int off = i * b;
            c.descifrarBloque(datos, off, tmp, 0);                                       // D(C_i)
            for (int j = 0; j < b; j++) salida[off + j] = (byte) (tmp[j] ^ anterior[j]); // ^ C_{i-1}
            System.arraycopy(datos, off, anterior, 0, b);
        }
        return salida;
    }

    // ------------------------------------------------------------------ CFB
    private static byte[] cfb(byte[] datos, CifradorBloque c, byte[] iv, boolean cifrar) {
        int b = c.tamanoBloque();
        validarIV(iv, b);
        byte[] salida = new byte[datos.length];
        byte[] anterior = iv.clone();          // C_{i-1}
        byte[] flujo = new byte[b];
        for (int off = 0; off < datos.length; off += b) {
            c.cifrarBloque(anterior, 0, flujo, 0);   // E(C_{i-1})  (¡en CFB siempre se usa E!)
            int len = Math.min(b, datos.length - off);
            for (int j = 0; j < len; j++) salida[off + j] = (byte) (datos[off + j] ^ flujo[j]);
            // El siguiente "anterior" es siempre el bloque CIFRADO
            byte[] cifrado = cifrar ? salida : datos;
            if (len == b) System.arraycopy(cifrado, off, anterior, 0, b);
        }
        return salida;
    }

    private static void validarIV(byte[] iv, int b) {
        if (iv == null || iv.length != b) {
            throw new IllegalArgumentException(
                "El IV debe tener exactamente " + b + " bytes (tiene "
                + (iv == null ? 0 : iv.length) + ").");
        }
    }
}
