import os
import secrets
import uuid
from datetime import datetime, timezone
from functools import wraps

import click
import psycopg
from flask import Flask, abort, flash, g, redirect, render_template, request, send_from_directory, session, url_for
from psycopg.rows import dict_row
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config


PERFIS_GESTAO = {"COORDENACAO", "SECRETARIA", "ADMINISTRADOR"}
PERFIS_CADASTRO = (
    "ADMINISTRADOR",
    "COORDENACAO",
    "ESTUDANTE",
    "PROFESSOR",
)
SITUACOES = {"RASCUNHO", "ENVIADA", "PENDENTE_DOCUMENTO", "EM_ANALISE", "DEFERIDA", "INDEFERIDA", "EM_ACOMPANHAMENTO", "CONCLUIDA", "CANCELADA"}


def conectar_banco():
    if "banco" not in g:
        g.banco = psycopg.connect(Config.DATABASE_URL, row_factory=dict_row, autocommit=True)
    return g.banco


def fechar_banco(_erro=None):
    banco = g.pop("banco", None)
    if banco is not None:
        banco.close()


def login_exigido(funcao):
    @wraps(funcao)
    def protegida(*argumentos, **parametros):
        if g.usuario is None:
            flash("Realize o login para acessar esta página.", "erro")
            return redirect(url_for("login"))
        return funcao(*argumentos, **parametros)
    return protegida


def perfis_exigidos(*perfis):
    def decorador(funcao):
        @wraps(funcao)
        @login_exigido
        def protegida(*argumentos, **parametros):
            if g.usuario["perfil"] not in perfis:
                abort(403)
            return funcao(*argumentos, **parametros)
        return protegida
    return decorador


def inteiro_formulario(nome):
    try:
        return int(request.form.get(nome, ""))
    except ValueError:
        abort(400)


def criar_aplicacao():
    aplicacao = Flask(__name__, template_folder="views")
    aplicacao.config.from_object(Config)
    os.makedirs(aplicacao.config["UPLOAD_FOLDER"], exist_ok=True)
    aplicacao.teardown_appcontext(fechar_banco)

    @aplicacao.before_request
    def preparar_requisicao():
        g.usuario = None
        usuario_id = session.get("usuario_id")
        if usuario_id is not None:
            g.usuario = conectar_banco().execute(
                "SELECT id_usuario, nome, email, perfil::text AS perfil FROM usuario WHERE id_usuario = %s AND ativo = TRUE",
                (usuario_id,),
            ).fetchone()
        if request.method == "POST":
            recebido = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
            esperado = session.get("csrf_token", "")
            if not esperado or not secrets.compare_digest(esperado, recebido):
                abort(400)

    @aplicacao.context_processor
    def dados_globais():
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        return {"csrf_token": session["csrf_token"], "situacoes": sorted(SITUACOES)}

    @aplicacao.route("/", methods=["GET", "POST"])
    @aplicacao.route("/login", methods=["GET", "POST"])
    def login():
        if g.usuario is not None:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            senha = request.form.get("senha", "")
            usuario = None
            if email and senha:
                usuario = conectar_banco().execute(
                    "SELECT id_usuario, senha_hash FROM usuario WHERE LOWER(email) = %s AND ativo = TRUE",
                    (email,),
                ).fetchone()
            if usuario is None or not check_password_hash(usuario["senha_hash"], senha):
                flash("E-mail ou senha inválidos.", "erro")
                return render_template("index.html", pagina="login")
            session.clear()
            session["usuario_id"] = usuario["id_usuario"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            flash("Login realizado com sucesso.", "sucesso")
            return redirect(url_for("dashboard"))
        return render_template("index.html", pagina="login")

    @aplicacao.route("/recuperar", methods=["GET", "POST"])
    def recuperar():
        if request.method == "POST":
            flash("Solicite à administração a redefinição segura da senha.", "sucesso")
        return render_template("index.html", pagina="recuperar")

    @aplicacao.route("/dashboard")
    @login_exigido
    def dashboard():
        banco = conectar_banco()
        parametros = []
        filtro = ""
        if g.usuario["perfil"] == "ESTUDANTE":
            filtro = "WHERE s.id_estudante = %s"
            parametros.append(g.usuario["id_usuario"])
        elif g.usuario["perfil"] == "PROFESSOR":
            filtro = "WHERE EXISTS (SELECT 1 FROM solicitacao_disciplina sd WHERE sd.id_solicitacao = s.id_solicitacao AND sd.id_professor = %s)"
            parametros.append(g.usuario["id_usuario"])
        elif request.args.get("situacao") in SITUACOES:
            filtro = "WHERE s.situacao_atual = %s::situacao_solicitacao"
            parametros.append(request.args["situacao"])
        solicitacoes = banco.execute(
            f"""
            SELECT s.id_solicitacao, s.protocolo, s.data_solicitacao, s.data_inicio,
                   s.data_fim, s.motivo, s.situacao_atual::text AS situacao_atual,
                   u.nome AS estudante_nome, e.matricula, e.curso, e.turma
            FROM solicitacao s
            JOIN estudante e ON e.id_usuario = s.id_estudante
            JOIN usuario u ON u.id_usuario = e.id_usuario
            {filtro}
            ORDER BY s.data_solicitacao DESC
            """,
            parametros,
        ).fetchall()
        estudantes = []
        if g.usuario["perfil"] in PERFIS_GESTAO:
            estudantes = banco.execute(
                """
                SELECT e.id_usuario, u.nome, e.matricula, e.curso, e.turma
                FROM estudante e JOIN usuario u ON u.id_usuario = e.id_usuario
                WHERE u.ativo = TRUE ORDER BY u.nome
                """
            ).fetchall()
        return render_template("index.html", pagina="dashboard", solicitacoes=solicitacoes, estudantes=estudantes)

    @aplicacao.route("/usuarios", methods=["POST"])
    @perfis_exigidos("COORDENACAO", "ADMINISTRADOR")
    def cadastrar_usuario():
        nome = request.form.get("nome", "").strip()
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")
        perfil = request.form.get("perfil", "").upper()
        matricula = request.form.get("matricula", "").strip()
        if not all((nome, email, senha)) or perfil not in {"ESTUDANTE", "PROFESSOR", "COORDENACAO", "ADMINISTRADOR"} or (perfil in {"ESTUDANTE", "PROFESSOR"} and not matricula) or (perfil == "ADMINISTRADOR" and g.usuario["perfil"] != "ADMINISTRADOR"):
            flash("Preencha corretamente os dados obrigatórios.", "erro")
            return redirect(url_for("dashboard"))
        try:
            with conectar_banco().transaction():
                usuario = conectar_banco().execute(
                    "INSERT INTO usuario (nome, email, senha_hash, perfil) VALUES (%s, %s, %s, %s::perfil_usuario) RETURNING id_usuario", (nome, email, generate_password_hash(senha), perfil),
                ).fetchone()
                if perfil == "ESTUDANTE":
                    conectar_banco().execute(
                        "INSERT INTO estudante (id_usuario, matricula, curso, turma) VALUES (%s, %s, %s, %s)",
                        (usuario["id_usuario"], matricula, request.form.get("curso", "").strip(), request.form.get
                        ("turma", "").strip() or None),
                    )
                elif perfil == "PROFESSOR":
                    conectar_banco().execute(
                        "INSERT INTO professor (id_usuario, matricula_funcional, area_atuacao) VALUES (%s, %s, %s)",
                        (usuario["id_usuario"], matricula, request.form.get("area_atuacao", "").strip() or None),
                    )
        except psycopg.IntegrityError:
            flash("E-mail ou matrícula já cadastrados, ou dados inválidos.", "erro")
            return redirect(url_for("dashboard"))
        flash("Usuário cadastrado com sucesso.", "sucesso")
        return redirect(url_for("dashboard"))

    @aplicacao.route("/disciplinas", methods=["POST"])
    @perfis_exigidos("COORDENACAO", "SECRETARIA", "ADMINISTRADOR")
    def cadastrar_disciplina():
        codigo = request.form.get("codigo", "").strip().upper()
        nome = request.form.get("nome", "").strip()
        try:
            carga_horaria = int(request.form.get("carga_horaria", ""))
        except ValueError:
            carga_horaria = 0
        if not codigo or not nome or carga_horaria <= 0:
            flash("Informe corretamente os dados da disciplina.", "erro")
            return redirect(url_for("dashboard"))
        try:
            with conectar_banco().transaction():
                conectar_banco().execute(
                    "INSERT INTO disciplina (codigo, nome, carga_horaria) VALUES (%s, %s, %s)",
                    (codigo, nome, carga_horaria),
                )
        except psycopg.IntegrityError:
            flash("O código da disciplina já existe.", "erro")
            return redirect(url_for("dashboard"))
        flash("Disciplina cadastrada com sucesso.", "sucesso")
        return redirect(url_for("dashboard"))

    @aplicacao.route("/solicitacoes", methods=["POST"])
    @login_exigido
    def cadastrar_solicitacao():
        if g.usuario["perfil"] not in PERFIS_GESTAO | {"ESTUDANTE"}:
            abort(403)
        id_estudante = g.usuario["id_usuario"] if g.usuario["perfil"] == "ESTUDANTE" else inteiro_formulario("id_estudante")
        data_inicio = request.form.get("data_inicio", "")
        data_fim = request.form.get("data_fim", "")
        motivo = request.form.get("motivo", "").strip()
        if not all((data_inicio, data_fim, motivo)):
            flash("Informe o período e o motivo.", "erro")
            return redirect(url_for("dashboard"))
        protocolo = f"REG-{datetime.now(timezone.utc).year}-{uuid.uuid4().hex[:8].upper()}"
        situacao = "ENVIADA"
        try:
            with conectar_banco().transaction():
                solicitacao = conectar_banco().execute(
                    """
                    INSERT INTO solicitacao (id_estudante, protocolo, data_inicio, data_fim, motivo, situacao_atual)
                    VALUES (%s, %s, %s, %s, %s, %s::situacao_solicitacao) RETURNING id_solicitacao
                    """,
                    (id_estudante, protocolo, data_inicio, data_fim, motivo, situacao),
                ).fetchone()
                conectar_banco().execute(
                    """
                    INSERT INTO historico_situacao (id_solicitacao, id_usuario, situacao_anterior, nova_situacao, 
                    justificativa)
                    VALUES (%s, %s, NULL, %s::situacao_solicitacao, %s)
                    """,
                    (solicitacao["id_solicitacao"], g.usuario["id_usuario"], situacao, "Solicitação cadastrada"),
                )
        except (psycopg.IntegrityError, psycopg.DataError):
            flash("Não foi possível cadastrar a solicitação. Verifique os dados.", "erro")
            return redirect(url_for("dashboard"))
        flash(f"Solicitação {protocolo} cadastrada.", "sucesso")
        return redirect(url_for("detalhar_solicitacao", id_solicitacao=solicitacao["id_solicitacao"]))

    @aplicacao.route("/solicitacoes/<int:id_solicitacao>")
    @login_exigido
    def detalhar_solicitacao(id_solicitacao):
        banco = conectar_banco()
        solicitacao = banco.execute(
            """
            SELECT s.*, s.situacao_atual::text AS situacao_atual, u.nome AS estudante_nome,
                   e.matricula, e.curso, e.turma
            FROM solicitacao s JOIN estudante e ON e.id_usuario = s.id_estudante
            JOIN usuario u ON u.id_usuario = e.id_usuario WHERE s.id_solicitacao = %s
            """,
            (id_solicitacao,),
        ).fetchone()
        if solicitacao is None:
            abort(404)
        if g.usuario["perfil"] == "ESTUDANTE" and solicitacao["id_estudante"] != g.usuario["id_usuario"]:
            abort(403)
        if g.usuario["perfil"] == "PROFESSOR":
            permitido = conectar_banco().execute(
                "SELECT 1 FROM solicitacao_disciplina WHERE id_solicitacao = %s AND id_professor = %s",
                (id_solicitacao, g.usuario["id_usuario"]),
            ).fetchone()
            if permitido is None:
                abort(403)
        documentos = banco.execute(
            "SELECT d.*, u.nome AS usuario_envio FROM documento d JOIN usuario u ON u.id_usuario = d.id_usuario_envio WHERE d.id_solicitacao = %s ORDER BY d.data_envio DESC",
            (id_solicitacao,),
        ).fetchall()
        historico = banco.execute(
            """
            SELECT h.*, h.situacao_anterior::text AS situacao_anterior, h.nova_situacao::text AS nova_situacao, u.nome AS usuario_nome
            FROM historico_situacao h JOIN usuario u ON u.id_usuario = h.id_usuario
            WHERE h.id_solicitacao = %s ORDER BY h.data_hora DESC
            """,
            (id_solicitacao,),
        ).fetchall()
        vinculos = banco.execute(
            """
            SELECT sd.*, d.codigo, d.nome AS disciplina_nome, u.nome AS professor_nome
            FROM solicitacao_disciplina sd JOIN disciplina d ON d.id_disciplina = sd.id_disciplina
            JOIN usuario u ON u.id_usuario = sd.id_professor
            WHERE sd.id_solicitacao = %s ORDER BY d.nome
            """,
            (id_solicitacao,),
        ).fetchall()
        ids_vinculos = [v["id_vinculo"] for v in vinculos]
        avaliacoes = []
        if ids_vinculos:
            avaliacoes = banco.execute(
                "SELECT *, situacao::text AS situacao FROM avaliacao WHERE id_vinculo = ANY(%s::bigint[]) ORDER BY prazo DESC",
                (ids_vinculos,),
            ).fetchall()
        disciplinas = banco.execute("SELECT * FROM disciplina WHERE ativa = TRUE ORDER BY nome").fetchall()
        professores = banco.execute(
            "SELECT p.id_usuario, u.nome, p.area_atuacao FROM professor p JOIN usuario u ON u.id_usuario = p.id_usuario WHERE u.ativo = TRUE ORDER BY u.nome"
        ).fetchall()
        return render_template("index.html", pagina="solicitacao", solicitacao=solicitacao, documentos=documentos, historico=historico, vinculos=vinculos, avaliacoes=avaliacoes, disciplinas=disciplinas, professores=professores)

    @aplicacao.route("/solicitacoes/<int:id_solicitacao>/situacao", methods=["POST"])
    @perfis_exigidos("COORDENACAO", "SECRETARIA", "ADMINISTRADOR")
    def alterar_situacao(id_solicitacao):
        nova = request.form.get("nova_situacao", "")
        if nova not in SITUACOES:
            abort(400)
        with conectar_banco().transaction():
            atual = conectar_banco().execute(
                "SELECT situacao_atual::text AS situacao FROM solicitacao WHERE id_solicitacao = %s FOR UPDATE",
                (id_solicitacao,),
            ).fetchone()
            if atual is None:
                abort(404)
            if atual["situacao"] == nova:
                flash("A solicitação já está nessa situação.", "erro")
                return redirect(url_for("detalhar_solicitacao", id_solicitacao=id_solicitacao))
            conectar_banco().execute(
                "UPDATE solicitacao SET situacao_atual = %s::situacao_solicitacao, atualizado_em = CURRENT_TIMESTAMP WHERE id_solicitacao = %s",
                (nova, id_solicitacao),
            )
            conectar_banco().execute(
                """
                INSERT INTO historico_situacao (id_solicitacao, id_usuario, situacao_anterior, nova_situacao, justificativa)
                VALUES (%s, %s, %s::situacao_solicitacao, %s::situacao_solicitacao, %s)
                """,
                (id_solicitacao, g.usuario["id_usuario"], atual["situacao"], nova, request.form.get("justificativa", "").strip() or None),
            )
        flash("Situação atualizada com sucesso.", "sucesso")
        return redirect(url_for("detalhar_solicitacao", id_solicitacao=id_solicitacao))

    @aplicacao.route("/solicitacoes/<int:id_solicitacao>/documentos", methods=["POST"])
    @login_exigido
    def enviar_documento(id_solicitacao):
        arquivo = request.files.get("arquivo")
        tipo = request.form.get("tipo", "").strip()
        solicitacao = conectar_banco().execute("SELECT id_estudante FROM solicitacao WHERE id_solicitacao = %s", (id_solicitacao,)).fetchone()
        if solicitacao is None:
            abort(404)
        if g.usuario["perfil"] == "ESTUDANTE" and solicitacao["id_estudante"] != g.usuario["id_usuario"]:
            abort(403)
        if g.usuario["perfil"] == "PROFESSOR":
            permitido = conectar_banco().execute(
                "SELECT 1 FROM solicitacao_disciplina WHERE id_solicitacao = %s AND id_professor = %s",
                (id_solicitacao, g.usuario["id_usuario"]),
            ).fetchone()
            if permitido is None:
                abort(403)
        if arquivo is None or not arquivo.filename or not tipo:
            flash("Informe o tipo e selecione um arquivo.", "erro")
            return redirect(url_for("detalhar_solicitacao", id_solicitacao=id_solicitacao))
        original = secure_filename(arquivo.filename)
        extensao = os.path.splitext(original)[1].lower()
        if extensao not in aplicacao.config["EXTENSOES_PERMITIDAS"]:
            flash("Formato de arquivo não permitido.", "erro")
            return redirect(url_for("detalhar_solicitacao", id_solicitacao=id_solicitacao))
        armazenado = f"{uuid.uuid4().hex}{extensao}"
        caminho = os.path.join(aplicacao.config["UPLOAD_FOLDER"], armazenado)
        arquivo.save(caminho)
        try:
            with conectar_banco().transaction():
                conectar_banco().execute(
                    """
                    INSERT INTO documento (id_solicitacao, id_usuario_envio, tipo, nome_arquivo, caminho_armazenamento, tipo_mime, tamanho_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (id_solicitacao, g.usuario["id_usuario"], tipo, original, armazenado, arquivo.mimetype, os.path.getsize(caminho)),
                )
        except Exception:
            if os.path.exists(caminho):
                os.remove(caminho)
            raise
        flash("Documento enviado com sucesso.", "sucesso")
        return redirect(url_for("detalhar_solicitacao", id_solicitacao=id_solicitacao))

    @aplicacao.route("/documentos/<int:id_documento>/baixar")
    @login_exigido
    def baixar_documento(id_documento):
        documento = conectar_banco().execute(
            """
            SELECT d.nome_arquivo, d.caminho_armazenamento, s.id_estudante,
                   EXISTS (SELECT 1 FROM solicitacao_disciplina sd WHERE sd.id_solicitacao = s.id_solicitacao AND sd.id_professor = %s) AS professor_vinculado
            FROM documento d JOIN solicitacao s ON s.id_solicitacao = d.id_solicitacao
            WHERE d.id_documento = %s
            """,
            (g.usuario["id_usuario"], id_documento),
        ).fetchone()
        if documento is None:
            abort(404)
        permitido = g.usuario["perfil"] in PERFIS_GESTAO
        permitido = permitido or documento["id_estudante"] == g.usuario["id_usuario"]
        permitido = permitido or documento["professor_vinculado"]
        if not permitido:
            abort(403)
        return send_from_directory(
            aplicacao.config["UPLOAD_FOLDER"],
            documento["caminho_armazenamento"],
            as_attachment=True,
            download_name=documento["nome_arquivo"],
        )

    @aplicacao.route("/solicitacoes/<int:id_solicitacao>/disciplinas", methods=["POST"])
    @perfis_exigidos("COORDENACAO", "SECRETARIA", "ADMINISTRADOR")
    def vincular_disciplina(id_solicitacao):
        with conectar_banco().transaction():
            conectar_banco().execute(
                """
                INSERT INTO solicitacao_disciplina (id_solicitacao, id_disciplina, id_professor, plano_atividades)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (id_solicitacao, id_disciplina) DO UPDATE
                SET id_professor = EXCLUDED.id_professor, plano_atividades = EXCLUDED.plano_atividades
                """,
                (id_solicitacao, inteiro_formulario("id_disciplina"), inteiro_formulario("id_professor"), request.form.get("plano_atividades", "").strip() or None),
            )
        flash("Disciplina vinculada com sucesso.", "sucesso")
        return redirect(url_for("detalhar_solicitacao", id_solicitacao=id_solicitacao))

    @aplicacao.route("/vinculos/<int:id_vinculo>/avaliacoes", methods=["POST"])
    @perfis_exigidos("PROFESSOR", "COORDENACAO", "ADMINISTRADOR")
    def cadastrar_avaliacao(id_vinculo):
        vinculo = conectar_banco().execute("SELECT id_solicitacao, id_professor FROM solicitacao_disciplina WHERE id_vinculo = %s", (id_vinculo,)).fetchone()
        if vinculo is None:
            abort(404)
        if g.usuario["perfil"] == "PROFESSOR" and vinculo["id_professor"] != g.usuario["id_usuario"]:
            abort(403)
        titulo = request.form.get("titulo", "").strip()
        descricao = request.form.get("descricao", "").strip()
        prazo = request.form.get("prazo", "")
        if not all((titulo, descricao, prazo)):
            abort(400)
        with conectar_banco().transaction():
            conectar_banco().execute(
                "INSERT INTO avaliacao (id_vinculo, titulo, descricao, prazo, situacao) VALUES (%s, %s, %s, %s, 'DISPONIBILIZADA')",
                (id_vinculo, titulo, descricao, prazo),
            )
        flash("Avaliação cadastrada com sucesso.", "sucesso")
        return redirect(url_for("detalhar_solicitacao", id_solicitacao=vinculo["id_solicitacao"]))

    @aplicacao.route("/avaliacoes/<int:id_avaliacao>/entregar", methods=["POST"])
    @perfis_exigidos("ESTUDANTE")
    def entregar_avaliacao(id_avaliacao):
        avaliacao = conectar_banco().execute(
            """
            SELECT sd.id_solicitacao FROM avaliacao a JOIN solicitacao_disciplina sd ON sd.id_vinculo = a.id_vinculo
            JOIN solicitacao s ON s.id_solicitacao = sd.id_solicitacao
            WHERE a.id_avaliacao = %s AND s.id_estudante = %s
            """,
            (id_avaliacao, g.usuario["id_usuario"]),
        ).fetchone()
        if avaliacao is None:
            abort(404)
        with conectar_banco().transaction():
            conectar_banco().execute("UPDATE avaliacao SET data_entrega = CURRENT_TIMESTAMP, situacao = 'ENTREGUE' WHERE id_avaliacao = %s", (id_avaliacao,))
        flash("Entrega registrada com sucesso.", "sucesso")
        return redirect(url_for("detalhar_solicitacao", id_solicitacao=avaliacao["id_solicitacao"]))

    @aplicacao.route("/avaliacoes/<int:id_avaliacao>/avaliar", methods=["POST"])
    @perfis_exigidos("PROFESSOR", "COORDENACAO", "ADMINISTRADOR")
    def registrar_nota(id_avaliacao):
        try:
            nota = float(request.form.get("nota", ""))
        except ValueError:
            abort(400)
        if not 0 <= nota <= 100:
            abort(400)
        avaliacao = conectar_banco().execute(
            "SELECT sd.id_solicitacao, sd.id_professor FROM avaliacao a JOIN solicitacao_disciplina sd ON sd.id_vinculo = a.id_vinculo WHERE a.id_avaliacao = %s",
            (id_avaliacao,),
        ).fetchone()
        if avaliacao is None:
            abort(404)
        if g.usuario["perfil"] == "PROFESSOR" and avaliacao["id_professor"] != g.usuario["id_usuario"]:
            abort(403)
        with conectar_banco().transaction():
            conectar_banco().execute(
                "UPDATE avaliacao SET nota = %s, parecer = %s, situacao = 'AVALIADA' WHERE id_avaliacao = %s",
                (nota, request.form.get("parecer", "").strip() or None, id_avaliacao),
            )
        flash("Avaliação registrada com sucesso.", "sucesso")
        return redirect(url_for("detalhar_solicitacao", id_solicitacao=avaliacao["id_solicitacao"]))

    @aplicacao.route("/avaliacoes")
    @aplicacao.route("/conteudo")
    @login_exigido
    def conteudo():
        parametros = []
        filtro = ""
        if g.usuario["perfil"] == "ESTUDANTE":
            filtro = "WHERE s.id_estudante = %s"
            parametros.append(g.usuario["id_usuario"])
        elif g.usuario["perfil"] == "PROFESSOR":
            filtro = "WHERE sd.id_professor = %s"
            parametros.append(g.usuario["id_usuario"])
        conteudos = conectar_banco().execute(
            f"""
            SELECT a.id_avaliacao, a.titulo, a.descricao, a.prazo, a.data_entrega, a.nota, a.parecer,
                   a.situacao::text AS situacao, sd.id_vinculo, sd.id_solicitacao,
                   d.nome AS disciplina_nome, up.nome AS professor_nome, ue.nome AS estudante_nome
            FROM avaliacao a JOIN solicitacao_disciplina sd ON sd.id_vinculo = a.id_vinculo
            JOIN solicitacao s ON s.id_solicitacao = sd.id_solicitacao
            JOIN disciplina d ON d.id_disciplina = sd.id_disciplina
            JOIN usuario up ON up.id_usuario = sd.id_professor
            JOIN usuario ue ON ue.id_usuario = s.id_estudante
            {filtro} ORDER BY a.prazo DESC
            """,
            parametros,
        ).fetchall()
        return render_template("index.html", pagina="conteudo", conteudos=conteudos)

    @aplicacao.route("/materiais")
    @login_exigido
    def materiais():
        banco = conectar_banco()
        publicacoes = banco.execute("""
            SELECT m.id_material, m.titulo, m.descricao, m.tipo, m.nome_arquivo,
                   m.publicado_em, d.nome AS disciplina_nome, u.nome AS professor_nome
            FROM material m JOIN usuario u ON u.id_usuario = m.id_professor
            LEFT JOIN disciplina d ON d.id_disciplina = m.id_disciplina
            WHERE m.ativo = TRUE ORDER BY m.publicado_em DESC
        """).fetchall()
        disciplinas = banco.execute("SELECT id_disciplina, nome FROM disciplina WHERE ativa = TRUE ORDER BY nome").fetchall()
        return render_template("index.html", pagina="materiais", publicacoes=publicacoes, disciplinas=disciplinas)

    @aplicacao.route("/materiais/publicar", methods=["POST"])
    @perfis_exigidos("PROFESSOR", "ADMINISTRADOR")
    def publicar_material():
        titulo = request.form.get("titulo", "").strip()
        descricao = request.form.get("descricao", "").strip()
        tipo = request.form.get("tipo", "")
        id_disciplina = request.form.get("id_disciplina") or None
        arquivo = request.files.get("arquivo")
        if not titulo or tipo not in {"MATERIAL", "MATERIA", "POSTAGEM"}:
            abort(400)
        if tipo == "MATERIAL" and (arquivo is None or not arquivo.filename):
            flash("Selecione um arquivo para publicar o material.", "erro")
            return redirect(url_for("materiais"))
        nome_original = None
        nome_salvo = None
        if arquivo and arquivo.filename:
            nome_original = secure_filename(arquivo.filename)
            extensao = os.path.splitext(nome_original)[1].lower()
            if not nome_original or extensao not in aplicacao.config["EXTENSOES_PERMITIDAS"]:
                abort(400)
            nome_salvo = uuid.uuid4().hex + extensao
            arquivo.save(os.path.join(aplicacao.config["UPLOAD_FOLDER"], nome_salvo))
        try:
            with conectar_banco().transaction():
                conectar_banco().execute("""
                    INSERT INTO material (id_professor, id_disciplina, titulo, descricao, tipo, nome_arquivo, caminho_arquivo)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                """, (g.usuario["id_usuario"], id_disciplina, titulo, descricao, tipo, nome_original, nome_salvo))
        except Exception:
            if nome_salvo:
                os.remove(os.path.join(aplicacao.config["UPLOAD_FOLDER"], nome_salvo))
            raise
        flash("Publicação realizada com sucesso.", "sucesso")
        return redirect(url_for("materiais"))

    @aplicacao.route("/materiais/<int:id_material>/baixar")
    @login_exigido
    def baixar_material(id_material):
        material = conectar_banco().execute("SELECT nome_arquivo, caminho_arquivo FROM material WHERE id_material = %s AND ativo = TRUE", (id_material,)).fetchone()
        if material is None or not material["caminho_arquivo"]:
            abort(404)
        return send_from_directory(aplicacao.config["UPLOAD_FOLDER"], material["caminho_arquivo"], as_attachment=True, download_name=material["nome_arquivo"])

    @aplicacao.route("/usuarios", methods=["GET"])
    @perfis_exigidos("ADMINISTRADOR", "COORDENACAO")
    def listar_usuarios():
        usuarios = conectar_banco().execute("SELECT id_usuario, nome, email, perfil::text AS perfil, ativo FROM usuario ORDER BY nome").fetchall()
        return render_template("index.html", pagina="usuarios", usuarios=usuarios)

    @aplicacao.route("/usuarios/<int:id_usuario>/editar", methods=["POST"])
    @perfis_exigidos("ADMINISTRADOR")
    def editar_usuario(id_usuario):
        nome = request.form.get("nome", "").strip()
        email = request.form.get("email", "").strip().lower()
        if not nome or not email:
            abort(400)
        try:
            with conectar_banco().transaction():
                atualizado = conectar_banco().execute("UPDATE usuario SET nome = %s, email = %s, atualizado_em = CURRENT_TIMESTAMP WHERE id_usuario = %s RETURNING id_usuario", (nome, email, id_usuario)).fetchone()
                if atualizado is None:
                    abort(404)
        except psycopg.IntegrityError:
            flash("E-mail já cadastrado.", "erro")
            return redirect(url_for("listar_usuarios"))
        flash("Usuário atualizado.", "sucesso")
        return redirect(url_for("listar_usuarios"))

    @aplicacao.route("/usuarios/<int:id_usuario>/excluir", methods=["POST"])
    @perfis_exigidos("ADMINISTRADOR")
    def excluir_usuario(id_usuario):
        if id_usuario == g.usuario["id_usuario"]:
            abort(400)
        atualizado = conectar_banco().execute("UPDATE usuario SET ativo = FALSE, atualizado_em = CURRENT_TIMESTAMP WHERE id_usuario = %s RETURNING id_usuario", (id_usuario,)).fetchone()
        if atualizado is None:
            abort(404)
        flash("Usuário desativado, preservando o histórico.", "sucesso")
        return redirect(url_for("listar_usuarios"))

    @aplicacao.route("/logout", methods=["POST"])
    @login_exigido
    def logout():
        session.clear()
        flash("Sessão encerrada com sucesso.", "sucesso")
        return redirect(url_for("login"))

    @aplicacao.errorhandler(400)
    def erro_400(_erro):
        return render_template("erro.html", codigo=400, mensagem="Requisição inválida."), 400

    @aplicacao.errorhandler(403)
    def erro_403(_erro):
        return render_template("erro.html", codigo=403, mensagem="Você não possui permissão para esta operação."), 403

    @aplicacao.errorhandler(404)
    def erro_404(_erro):
        return render_template("erro.html", codigo=404, mensagem="Registro ou página não encontrado."), 404


    @aplicacao.cli.command("criar-usuario")
    @click.option("--nome", prompt=True)
    @click.option("--email", prompt=True)
    @click.option("--senha", prompt=True, hide_input=True, confirmation_prompt=True)
    @click.option("--perfil", type=click.Choice(PERFIS_CADASTRO), prompt=True)
    def criar_usuario_comando(nome, email, senha, perfil):
        nome = nome.strip()
        email = email.strip().lower()

        if not nome or not email or not senha:
            raise click.ClickException("Nome, e-mail e senha são obrigatórios.")

        dados_estudante = None
        dados_professor = None

        if perfil == "ESTUDANTE":
            matricula = click.prompt("Matrícula").strip()
            curso = click.prompt("Curso").strip()
            turma = click.prompt("Turma", default="", show_default=False).strip()

            if not matricula or not curso:
                raise click.ClickException("Matrícula e curso são obrigatórios.")

            dados_estudante = (matricula, curso, turma or None)

        elif perfil == "PROFESSOR":
            matricula_funcional = click.prompt("Matrícula funcional").strip()
            area_atuacao = click.prompt(
                "Área de atuação",
                default="",
                show_default=False
            ).strip()

            if not matricula_funcional:
                raise click.ClickException("Matrícula funcional é obrigatória.")

            dados_professor = (matricula_funcional, area_atuacao or None)

        try:
            with aplicacao.app_context():
                banco = conectar_banco()

                with banco.transaction():
                    usuario = banco.execute(
                        """
                        INSERT INTO usuario (
                            nome,
                            email,
                            senha_hash,
                            perfil
                        )
                        VALUES (%s, %s, %s, %s::perfil_usuario)
                        RETURNING id_usuario
                        """,
                        (
                            nome,
                            email,
                            generate_password_hash(senha),
                            perfil
                        )
                    ).fetchone()

                    id_usuario = usuario["id_usuario"]

                    if dados_estudante is not None:
                        banco.execute(
                            """
                            INSERT INTO estudante (
                                id_usuario,
                                matricula,
                                curso,
                                turma
                            )
                            VALUES (%s, %s, %s, %s)
                            """,
                            (id_usuario, *dados_estudante)
                        )

                    if dados_professor is not None:
                        banco.execute(
                            """
                            INSERT INTO professor (
                                id_usuario,
                                matricula_funcional,
                                area_atuacao
                            )
                            VALUES (%s, %s, %s)
                            """,
                            (id_usuario, *dados_professor)
                        )

                click.echo(
                    f"Usuário {nome} criado com sucesso. "
                    f"Identificador: {id_usuario}. Perfil: {perfil}."
                )

        except Exception as erro:
            raise click.ClickException(
                f"Não foi possível cadastrar o usuário: {erro}"
            ) from erro


    @aplicacao.cli.command("verificar-banco")
    def verificar_banco_comando():
        esperadas = {
            "usuario", "estudante", "professor", "solicitacao", "documento",
            "disciplina", "solicitacao_disciplina", "avaliacao", "historico_situacao",
        }
        with aplicacao.app_context():
            banco = conectar_banco()
            nome_banco = banco.execute("SELECT current_database() AS nome").fetchone()["nome"]
            encontradas = {
                linha["table_name"]
                for linha in banco.execute(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                ).fetchall()
            }
        ausentes = esperadas - encontradas
        if ausentes:
            raise click.ClickException(f"Tabelas ausentes: {', '.join(sorted(ausentes))}")
        click.echo(f"Banco {nome_banco} compatível com o REGDOM.")

    return aplicacao


app = criar_aplicacao()


if __name__ == "__main__":
    app.run(debug=Config.DEBUG)
