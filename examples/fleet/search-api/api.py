from fastapi import FastAPI
import yaml

app = FastAPI()


@app.get("/synonyms")
def synonyms():
    return yaml.load(open("synonyms.yml"), Loader=yaml.FullLoader)
