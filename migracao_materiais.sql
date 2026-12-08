CREATE TABLE IF NOT EXISTS material (
    id_material BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id_professor BIGINT NOT NULL REFERENCES usuario(id_usuario) ON DELETE RESTRICT,
    id_disciplina BIGINT REFERENCES disciplina(id_disciplina) ON DELETE SET NULL,
    titulo VARCHAR(200) NOT NULL,
    descricao TEXT NOT NULL DEFAULT '',
    tipo VARCHAR(20) NOT NULL CHECK (tipo IN ('MATERIAL', 'MATERIA', 'POSTAGEM')),
    nome_arquivo VARCHAR(255),
    caminho_arquivo TEXT,
    ativo BOOLEAN NOT NULL DEFAULT TRUE,
    publicado_em TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_material_publicado ON material(publicado_em DESC);
