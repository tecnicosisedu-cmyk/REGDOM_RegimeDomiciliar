CREATE TYPE perfil_usuario AS ENUM ('ESTUDANTE', 'PROFESSOR', 'COORDENACAO', 'SECRETARIA', 'ADMINISTRADOR');
CREATE TYPE situacao_solicitacao AS ENUM ('RASCUNHO', 'ENVIADA', 'PENDENTE_DOCUMENTO', 'EM_ANALISE', 'DEFERIDA', 'INDEFERIDA', 'EM_ACOMPANHAMENTO', 'CONCLUIDA', 'CANCELADA');
CREATE TYPE situacao_avaliacao AS ENUM ('PLANEJADA', 'DISPONIBILIZADA', 'ENTREGUE', 'AVALIADA', 'ATRASADA');

CREATE TABLE usuario (
    id_usuario BIGINT GENERATED ALWAYS AS IDENTITY,
    nome VARCHAR(150) NOT NULL,
    email VARCHAR(180) NOT NULL,
    senha_hash VARCHAR(255) NOT NULL,
    perfil perfil_usuario NOT NULL,
    ativo BOOLEAN NOT NULL DEFAULT TRUE,
    criado_em TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    atualizado_em TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_usuario PRIMARY KEY (id_usuario),
    CONSTRAINT uq_usuario_email UNIQUE (email)
);

CREATE TABLE estudante (
    id_usuario BIGINT NOT NULL,
    matricula VARCHAR(30) NOT NULL,
    curso VARCHAR(150) NOT NULL,
    turma VARCHAR(80),
    CONSTRAINT pk_estudante PRIMARY KEY (id_usuario),
    CONSTRAINT uq_estudante_matricula UNIQUE (matricula),
    CONSTRAINT fk_estudante_usuario FOREIGN KEY (id_usuario) REFERENCES usuario (id_usuario) ON DELETE RESTRICT
);

CREATE TABLE professor (
    id_usuario BIGINT NOT NULL,
    matricula_funcional VARCHAR(30) NOT NULL,
    area_atuacao VARCHAR(150),
    CONSTRAINT pk_professor PRIMARY KEY (id_usuario),
    CONSTRAINT uq_professor_matricula UNIQUE (matricula_funcional),
    CONSTRAINT fk_professor_usuario FOREIGN KEY (id_usuario) REFERENCES usuario (id_usuario) ON DELETE RESTRICT
);

CREATE TABLE solicitacao (
    id_solicitacao BIGINT GENERATED ALWAYS AS IDENTITY,
    id_estudante BIGINT NOT NULL,
    protocolo VARCHAR(40) NOT NULL,
    data_solicitacao TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    data_inicio DATE NOT NULL,
    data_fim DATE NOT NULL,
    motivo TEXT NOT NULL,
    situacao_atual situacao_solicitacao NOT NULL DEFAULT 'RASCUNHO',
    criado_em TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    atualizado_em TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_solicitacao PRIMARY KEY (id_solicitacao),
    CONSTRAINT uq_solicitacao_protocolo UNIQUE (protocolo),
    CONSTRAINT ck_solicitacao_periodo CHECK (data_fim >= data_inicio),
    CONSTRAINT fk_solicitacao_estudante FOREIGN KEY (id_estudante) REFERENCES estudante (id_usuario) ON DELETE RESTRICT
);

CREATE TABLE documento (
    id_documento BIGINT GENERATED ALWAYS AS IDENTITY,
    id_solicitacao BIGINT NOT NULL,
    id_usuario_envio BIGINT NOT NULL,
    tipo VARCHAR(80) NOT NULL,
    nome_arquivo VARCHAR(255) NOT NULL,
    caminho_armazenamento TEXT NOT NULL,
    tipo_mime VARCHAR(120),
    tamanho_bytes BIGINT,
    data_envio TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_documento PRIMARY KEY (id_documento),
    CONSTRAINT ck_documento_tamanho CHECK (tamanho_bytes IS NULL OR tamanho_bytes >= 0),
    CONSTRAINT fk_documento_solicitacao FOREIGN KEY (id_solicitacao) REFERENCES solicitacao (id_solicitacao) ON DELETE CASCADE,
    CONSTRAINT fk_documento_usuario FOREIGN KEY (id_usuario_envio) REFERENCES usuario (id_usuario) ON DELETE RESTRICT
);

CREATE TABLE disciplina (
    id_disciplina BIGINT GENERATED ALWAYS AS IDENTITY,
    codigo VARCHAR(30) NOT NULL,
    nome VARCHAR(150) NOT NULL,
    carga_horaria INTEGER NOT NULL,
    ativa BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT pk_disciplina PRIMARY KEY (id_disciplina),
    CONSTRAINT uq_disciplina_codigo UNIQUE (codigo),
    CONSTRAINT ck_disciplina_carga CHECK (carga_horaria > 0)
);

CREATE TABLE solicitacao_disciplina (
    id_vinculo BIGINT GENERATED ALWAYS AS IDENTITY,
    id_solicitacao BIGINT NOT NULL,
    id_disciplina BIGINT NOT NULL,
    id_professor BIGINT NOT NULL,
    plano_atividades TEXT,
    data_vinculo TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_solicitacao_disciplina PRIMARY KEY (id_vinculo),
    CONSTRAINT uq_solicitacao_disciplina UNIQUE (id_solicitacao, id_disciplina),
    CONSTRAINT fk_vinculo_solicitacao FOREIGN KEY (id_solicitacao) REFERENCES solicitacao (id_solicitacao) ON DELETE CASCADE,
    CONSTRAINT fk_vinculo_disciplina FOREIGN KEY (id_disciplina) REFERENCES disciplina (id_disciplina) ON DELETE RESTRICT,
    CONSTRAINT fk_vinculo_professor FOREIGN KEY (id_professor) REFERENCES professor (id_usuario) ON DELETE RESTRICT
);

CREATE TABLE avaliacao (
    id_avaliacao BIGINT GENERATED ALWAYS AS IDENTITY,
    id_vinculo BIGINT NOT NULL,
    titulo VARCHAR(150) NOT NULL,
    descricao TEXT NOT NULL,
    prazo TIMESTAMP WITH TIME ZONE NOT NULL,
    data_entrega TIMESTAMP WITH TIME ZONE,
    nota NUMERIC(5,2),
    parecer TEXT,
    situacao situacao_avaliacao NOT NULL DEFAULT 'PLANEJADA',
    criado_em TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_avaliacao PRIMARY KEY (id_avaliacao),
    CONSTRAINT ck_avaliacao_nota CHECK (nota IS NULL OR nota BETWEEN 0 AND 100),
    CONSTRAINT fk_avaliacao_vinculo FOREIGN KEY (id_vinculo) REFERENCES solicitacao_disciplina (id_vinculo) ON DELETE CASCADE
);

CREATE TABLE historico_situacao (
    id_historico BIGINT GENERATED ALWAYS AS IDENTITY,
    id_solicitacao BIGINT NOT NULL,
    id_usuario BIGINT NOT NULL,
    situacao_anterior situacao_solicitacao,
    nova_situacao situacao_solicitacao NOT NULL,
    justificativa TEXT,
    data_hora TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_historico_situacao PRIMARY KEY (id_historico),
    CONSTRAINT ck_historico_mudanca CHECK (situacao_anterior IS NULL OR situacao_anterior <> nova_situacao),
    CONSTRAINT fk_historico_solicitacao FOREIGN KEY (id_solicitacao) REFERENCES solicitacao (id_solicitacao) ON DELETE CASCADE,
    CONSTRAINT fk_historico_usuario FOREIGN KEY (id_usuario) REFERENCES usuario (id_usuario) ON DELETE RESTRICT
);

CREATE INDEX idx_solicitacao_estudante ON solicitacao (id_estudante);
CREATE INDEX idx_solicitacao_situacao ON solicitacao (situacao_atual);
CREATE INDEX idx_documento_solicitacao ON documento (id_solicitacao);
CREATE INDEX idx_vinculo_professor ON solicitacao_disciplina (id_professor);
CREATE INDEX idx_avaliacao_prazo ON avaliacao (prazo);
CREATE INDEX idx_historico_solicitacao_data ON historico_situacao (id_solicitacao, data_hora DESC);
