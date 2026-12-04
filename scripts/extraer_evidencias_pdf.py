from pathlib import Path
import fitz

PDF = Path('Documentacion_Red_Gestion_ACL_Hardening_CIS_Oliver_Eliam_Aquino_Paulino.pdf')
DEST = Path('evidencias')

# Página del informe, posición de la captura en esa página, archivo.
CAPTURAS = [
    (1, 0, '01_topologia_gns3.png'),
    (6, 0, '02_dhcp_snooping_binding.png'),
    (9, 0, '03_cis_antes.png'),
    (10, 0, '04_cis_ejecucion.png'),
    (11, 0, '05_cis_despues.png'),
    (12, 1, '06_cis_verificacion_consola.png'),
    (12, 0, '07_cis_final_26de26.png'),
]

DEST.mkdir(parents=True, exist_ok=True)
with fitz.open(PDF) as doc:
    for page, index, filename in CAPTURAS:
        images = doc[page - 1].get_images(full=True)
        if index >= len(images):
            raise ValueError(f'No se encontró la imagen {index} de la página {page}')
        data = doc.extract_image(images[index][0])
        if data['ext'].lower() != 'png':
            raise ValueError(f'Formato inesperado en página {page}: {data["ext"]}')
        target = DEST / filename
        target.write_bytes(data['image'])
        print(f'{target}: {data["width"]}x{data["height"]}')
