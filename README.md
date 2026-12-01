# Nexo MTR — Mobile

PWA em preto, branco e vidro transparente para controlar o agente Windows Nexo MTR pelo celular.

## O que já funciona

- instalação na tela inicial do iPhone e Android;
- login exclusivo com senha derivada por scrypt;
- uma única sessão ativa, logout e bloqueio de tentativas repetidas;
- painel de CPU, RAM, GPU, VRAM, uptime, apps e histórico;
- botões para ligar, desligar, cancelar, atualizar, abrir e fechar apps;
- cor, tamanho e formato de cada botão salvos no dispositivo;
- print pontual opcional com expiração de 60 segundos;
- modo de demonstração claramente identificado;
- geração do arquivo privado de pareamento do PC.

Nenhum token, senha, MAC ou segredo deve ser commitado. O estado privado é armazenado em um Vercel Blob privado e acessado apenas pelas Functions.

## Executar localmente

```bash
npm ci
MTR_SETUP_KEY="uma-chave-aleatoria-com-32-ou-mais-caracteres" npm start
```

Abra `http://localhost:8787`. O servidor local grava dados de teste em `data/`, que está no `.gitignore`.

## Publicar na Vercel

1. Crie um projeto ligado a este repositório.
2. Conecte um Vercel Blob privado ao projeto.
3. Cadastre as variáveis abaixo em Production e Preview.
4. Faça o primeiro deploy.
5. Em “Configurar meu primeiro acesso”, use o valor de `MTR_SETUP_KEY` uma única vez.

Variáveis:

```text
MTR_ORIGIN=https://URL-EXATA-DO-PROJETO
MTR_SETUP_KEY=uma-chave-aleatoria-com-32-ou-mais-caracteres
BLOB_READ_WRITE_TOKEN=criado-automaticamente-ao-conectar-o-blob
```

O PWA precisa de HTTPS para instalação e uso externo. A URL configurada em `MTR_ORIGIN` deve ser exatamente a origem pública, sem barra final.

## Testes

```bash
npm test
npm run build
```

Os testes cobrem autenticação, revogação de sessão, limite de tentativas, pareamento, separação dos tokens, lista de apps, expiração, confirmação e prevenção de repetição de comandos.

Projeto beta. Antes de uso diário, valide o agente no Windows, o consumo de RAM, o comportamento dos drivers de GPU e o Wake-on-LAN da sua placa.
