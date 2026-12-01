# Nexo MTR — Mobile

PWA leve para controlar o Nexo MTR do Windows pelo celular. O visual fica no celular; o PC executa somente um agente Go em segundo plano, sem IA e sem interface pesada.

## Fluxo do usuário

1. Cria a conta diretamente no PWA com uma senha de pelo menos 8 caracteres.
2. O app entra automaticamente e mostra um código aleatório de conexão válido por 10 minutos.
3. Baixa e executa `Nexo-MTR-Setup.exe` no Windows.
4. Digita o código no instalador uma única vez.
5. O serviço passa a iniciar com o Windows e o controle fica disponível no celular.

Cada conta possui sessão, dispositivo, chaves, telemetria, comandos e histórico próprios. A demonstração usa dados fictícios e não controla nenhum computador.

O celular e o PC só precisam de internet; eles podem estar em redes diferentes. Apenas o Wake-on-LAN de um PC completamente desligado depende de um relay ligado na mesma rede local do computador.

## Recursos

- instalação na tela inicial do iPhone e Android;
- contas separadas com senha derivada por scrypt;
- sessão única, logout e bloqueio de tentativas repetidas;
- pareamento de uso único por código curto;
- CPU, RAM, GPU, VRAM, uptime, aplicativos e histórico;
- ligar por Wake-on-LAN, desligar, cancelar, atualizar, abrir e fechar apps;
- personalização local dos botões;
- captura pontual opcional, eliminada do servidor após 60 segundos.

Nenhum token, senha, MAC ou segredo deve ser commitado. O estado privado fica em um Vercel Blob privado e só é acessado pelas Functions.

## Executar localmente

```bash
npm ci
npm start
```

Abra `http://localhost:8787`. O servidor local grava o estado em `data/`, ignorado pelo Git.

## Publicar na Vercel

1. Ligue o projeto ao repositório.
2. Conecte um Vercel Blob privado.
3. Opcionalmente defina `MTR_ORIGIN` com a URL pública exata, sem barra final.
4. Faça o deploy.

O Vercel cria `BLOB_READ_WRITE_TOKEN` ao conectar o Blob. Sem essa variável, a demonstração continua abrindo, mas contas e controle real ficam indisponíveis.

## Verificação

```bash
npm test
npm run build
```

Antes do uso diário, valide o instalador no Windows, o consumo de RAM, os drivers de GPU e o Wake-on-LAN da placa de rede.
