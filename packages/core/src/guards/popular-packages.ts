/** Frequently installed npm package names used for offline typo-squat checks. */
export const POPULAR_NPM_PACKAGES: readonly string[] = `
react react-dom react-native next vue vue-router nuxt angular @angular/core @angular/common @angular/cli svelte svelte-kit @sveltejs/kit
express fastify koa hapi @nestjs/core @nestjs/common @nestjs/cli nestjs passport jsonwebtoken bcrypt bcryptjs cors helmet morgan multer cookie-parser
lodash lodash-es underscore ramda date-fns moment dayjs luxon axios got node-fetch undici superagent ky qs query-string uuid nanoid cuid
typescript ts-node tsx vite vitest jest mocha chai sinon eslint prettier @typescript-eslint/parser @typescript-eslint/eslint-plugin eslint-config-prettier
webpack webpack-cli webpack-dev-server rollup esbuild parcel @swc/core babel-core @babel/core @babel/cli @babel/preset-env @babel/preset-react
postcss autoprefixer tailwindcss sass less stylus css-loader style-loader mini-css-extract-plugin html-webpack-plugin
@vitejs/plugin-react @vitejs/plugin-vue @vitejs/plugin-react-swc @babel/runtime core-js regenerator-runtime
commander yargs minimist inquirer prompts ora chalk kleur picocolors debug dotenv cross-env env-cmd
zod yup joi ajv superstruct valibot io-ts class-validator class-transformer typebox
prisma @prisma/client drizzle-orm sequelize typeorm mongoose mongodb pg mysql mysql2 sqlite3 better-sqlite3 redis ioredis
drizzle-kit knex objection kysely
react-hook-form formik @tanstack/react-query @tanstack/query-core swr zustand redux @reduxjs/toolkit react-redux mobx jotai recoil
react-use clsx classnames tailwind-merge lucide-react @mui/material @emotion/react @emotion/styled antd chakra-ui @chakra-ui/react
radix-ui @radix-ui/react-dialog shadcn-ui framer-motion motion react-spring gsap three @react-three/fiber
puppeteer playwright @playwright/test selenium-webdriver jsdom happy-dom cheerio
sharp canvas jimp image-size pdf-lib pdfkit puppeteer-core
socket.io socket.io-client ws graphql graphql-yoga apollo-server-express @apollo/server @apollo/client graphql-request urql
trpc @trpc/server @trpc/client @trpc/react-query
openai @anthropic-ai/sdk @google/generative-ai langchain @langchain/core
aws-sdk @aws-sdk/client-s3 @aws-sdk/client-lambda @aws-sdk/lib-storage @google-cloud/storage @azure/storage-blob
firebase firebase-admin @supabase/supabase-js @clerk/nextjs next-auth @auth/core passport-local passport-jwt
stripe @stripe/stripe-js paypal-rest-sdk
nodemailer emailjs-resend resend
express-rate-limit rate-limiter-flexible express-session express-validator express-async-errors
compression body-parser express-fileupload dotenv-expand
rxjs tslib reflect-metadata inversify
vscode @types/node @types/react @types/react-dom @types/express @types/jest @types/lodash @types/ws @types/uuid
@testing-library/react @testing-library/jest-dom @testing-library/user-event @testing-library/dom msw nock mockdate
husky lint-staged commitlint @commitlint/cli conventional-changelog-cli semantic-release changesets
turbo nx lerna npm-run-all concurrently rimraf del-cli copyfiles wait-on
readable-stream stream-json csv-parser papaparse fast-csv xlsx exceljs
yaml js-yaml toml xml2js fast-xml-parser json5 jsonc-parser jsonwebtoken jose
marked markdown-it remark unified rehype sanitize-html dompurify
highlight.js prismjs monaco-editor @monaco-editor/react codemirror
react-markdown next-themes vitest-mock-extended jest-mock-extended
formidable busboy archiver unzipper tar yauzl yazl
glob fast-glob minimatch micromatch chokidar
execa shelljs cross-spawn node-cron cron node-schedule
prom-client pino winston bunyan log4js
`.trim().split(/\s+/u);

/** Frequently installed PyPI package names used for offline typo-squat checks. */
export const POPULAR_PYPI_PACKAGES: readonly string[] = `
requests urllib3 httpx aiohttp httpcore certifi charset-normalizer idna beautifulsoup4 bs4 scrapy selenium playwright
numpy pandas scipy scikit-learn sklearn matplotlib seaborn plotly bokeh altair statsmodels sympy patsy
torch torchvision torchaudio tensorflow keras jax jaxlib transformers datasets tokenizers accelerate safetensors sentence-transformers
opencv-python pillow opencv-contrib-python imageio scikit-image pydicom albumentations
django djangorestframework flask fastapi starlette uvicorn gunicorn werkzeug jinja2 sanic tornado aiohttp bottle falcon
celery redis rq dramatiq apscheduler schedule
sqlalchemy alembic psycopg psycopg2-binary pymysql mysql-connector-python pymongo motor redis hiredis asyncpg aiosqlite
pydantic pydantic-settings marshmallow attrs dataclasses-json jsonschema
pytest pytest-cov pytest-asyncio hypothesis tox coverage nox black ruff flake8 pylint mypy pyright isort
poetry pip setuptools wheel build twine virtualenv pipenv uv
click typer rich textual tqdm colorama termcolor loguru structlog
python-dotenv environs dynaconf pyyaml ruamel-yaml toml tomli tomlkit
cryptography pycryptodome bcrypt passlib pyjwt authlib python-jose
paramiko fabric invoke ansible netmiko
google-cloud-storage google-cloud-bigquery google-cloud-pubsub boto3 botocore awscli azure-storage-blob azure-identity
openai anthropic google-generativeai langchain langchain-community llama-index litellm
lxml html5lib selectolax parsel trafilatura feedparser
python-dateutil arrow pendulum pytz tzdata
python-multipart email-validator aiosmtplib sendgrid
clickhouse-connect snowflake-connector-python psycopg2 duckdb polars dask pyarrow fastparquet
streamlit gradio dash panel voila nicegui
pyqt5 pyqt6 pyside6 kivy customtkinter wxpython
python-docx openpyxl xlsxwriter xlrd xlwt reportlab pypdf pymupdf pdfplumber
python-magic filetype chardet cchardet
networkx igraph graphviz pydot
pyyaml orjson ujson simplejson msgpack protobuf grpcio grpcio-tools
pyzmq websockets websocket-client python-socketio
httpie locust requests-mock responses respx vcrpy
factory-boy faker freezegun time-machine
numpy-financial sympy pint astropy mpmath
spacy nltk gensim textblob flair fasttext
lightgbm xgboost catboost imbalanced-learn optuna mlflow wandb
gymnasium stable-baselines3
pytest-mock pytest-xdist pytest-timeout pytest-benchmark
ruff-lsp python-lsp-server jedi rope
uvloop httptools watchfiles python-json-logger
python-slugify unidecode transliterate regex
pyperclip keyboard mouse pynput psutil platformdirs appdirs
docker kubernetes kubernetes-asyncio
scp sftpclient
fastapi-users sqlmodel databases aiomysql beanie dnspython zeroconf django-filter whitenoise
pytest-randomly pytest-env pytest-factoryboy pytest-httpx pytest-mock-resources pytest-postgresql pytest-django
sphinx mkdocs mkdocs-material pydocstyle pyupgrade flake8-bugbear types-requests pandas-stubs
sentry-sdk opentelemetry-api opentelemetry-sdk opentelemetry-instrumentation prometheus-client aiofiles filelock
packaging pygments six distro pip-tools pipx django-environ python-decouple fastapi-cli
httpx-sse annotated-types typing-extensions
`.trim().split(/\s+/u).filter(Boolean);
