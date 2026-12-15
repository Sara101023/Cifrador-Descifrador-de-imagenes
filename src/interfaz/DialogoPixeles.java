package interfaz;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;
import java.awt.image.BufferedImage;

/**
 * Ventana con la tabla de componentes RGB de cada píxel de una imagen.
 * La tabla se llena "bajo demanda" (solo las filas visibles), así que
 * funciona aunque la imagen tenga millones de píxeles.
 */
public class DialogoPixeles extends JDialog {

    public DialogoPixeles(Window padre, String titulo, BufferedImage img) {
        super(padre, "Componentes RGB — " + titulo, ModalityType.MODELESS);
        int w = img.getWidth(), h = img.getHeight();

        AbstractTableModel modelo = new AbstractTableModel() {
            private final String[] columnas = {"#", "X", "Y", "R", "G", "B", "Hex", "Bytes en la secuencia"};

            @Override public int getRowCount() { return w * h; }
            @Override public int getColumnCount() { return columnas.length; }
            @Override public String getColumnName(int c) { return columnas[c]; }

            @Override
            public Object getValueAt(int fila, int col) {
                int x = fila % w, y = fila / w;
                int p = img.getRGB(x, y);
                int r = (p >> 16) & 0xFF, g = (p >> 8) & 0xFF, b = p & 0xFF;
                return switch (col) {
                    case 0 -> fila;
                    case 1 -> x;
                    case 2 -> y;
                    case 3 -> r;
                    case 4 -> g;
                    case 5 -> b;
                    case 6 -> String.format("#%02X%02X%02X", r, g, b);
                    default -> (fila * 3) + " a " + (fila * 3 + 2);
                };
            }
        };

        JTable tabla = new JTable(modelo);
        tabla.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        tabla.setRowHeight(20);
        DefaultTableCellRenderer derecha = new DefaultTableCellRenderer();
        derecha.setHorizontalAlignment(SwingConstants.RIGHT);
        for (int c = 0; c < 6; c++) tabla.getColumnModel().getColumn(c).setCellRenderer(derecha);
        // Columna que muestra el color del píxel
        tabla.getColumnModel().getColumn(6).setCellRenderer(new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean foc, int f, int c) {
                super.getTableCellRendererComponent(t, v, sel, foc, f, c);
                Color color = Color.decode(v.toString());
                setBackground(color);
                double luz = 0.299 * color.getRed() + 0.587 * color.getGreen() + 0.114 * color.getBlue();
                setForeground(luz > 128 ? Color.BLACK : Color.WHITE);
                return this;
            }
        });

        JLabel info = new JLabel(String.format(
            "  %d x %d píxeles = %,d píxeles  ·  %,d bytes RGB (3 bytes por píxel: R, G, B)", w, h, w * h, w * h * 3));
        info.setBorder(BorderFactory.createEmptyBorder(6, 4, 6, 4));

        JPanel ir = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JTextField txtX = new JTextField(5), txtY = new JTextField(5);
        JButton btnIr = new JButton("Ir al píxel");
        ir.add(new JLabel("X:")); ir.add(txtX); ir.add(new JLabel("Y:")); ir.add(txtY); ir.add(btnIr);
        btnIr.addActionListener(e -> {
            try {
                int x = Integer.parseInt(txtX.getText().trim()), y = Integer.parseInt(txtY.getText().trim());
                if (x < 0 || y < 0 || x >= w || y >= h) throw new NumberFormatException();
                int fila = y * w + x;
                tabla.setRowSelectionInterval(fila, fila);
                tabla.scrollRectToVisible(tabla.getCellRect(fila, 0, true));
            } catch (NumberFormatException ex) {
                JOptionPane.showMessageDialog(this, "Coordenadas fuera de la imagen (0..." + (w - 1)
                    + ", 0..." + (h - 1) + ").", "Píxel inválido", JOptionPane.WARNING_MESSAGE);
            }
        });

        setLayout(new BorderLayout());
        add(info, BorderLayout.NORTH);
        add(new JScrollPane(tabla), BorderLayout.CENTER);
        add(ir, BorderLayout.SOUTH);
        setSize(640, 520);
        setLocationRelativeTo(padre);
    }
}
