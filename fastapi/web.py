import threading
import time
import requests
import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Simple Test API")

items = [
    {"id": 1, "nama": "Item Pertama"},
    {"id": 2, "nama": "Item Kedua"},
]


class ItemInput(BaseModel):
    nama: str


@app.get("/api/data")
def get_data():
    return {
        "status": "success",
        "message": "GET request berhasil!",
        "data": items,
    }


@app.post("/api/data", status_code=201)
def post_data(payload: ItemInput):
    new_item = {"id": len(items) + 1, "nama": payload.nama}
    items.append(new_item)
    return {
        "status": "success",
        "message": "POST request berhasil!",
        "received": new_item,
    }


def run_auto_tests(base_url: str):
    # Tunggu sebentar sampai server siap menerima koneksi
    for _ in range(30):
        try:
            requests.get(f"{base_url}/api/data", timeout=1)
            break
        except requests.exceptions.RequestException:
            time.sleep(0.2)

    print("\n--- Menjalankan GET test ---")
    res_get = requests.get(f"{base_url}/api/data", timeout=5)
    print("Status:", res_get.status_code)
    print("Response:", res_get.json())

    print("\n--- Menjalankan POST test ---")
    res_post = requests.post(
        f"{base_url}/api/data",
        json={"nama": "Data Baru dari Python POST"},
        timeout=5,
    )
    print("Status:", res_post.status_code)
    print("Response:", res_post.json())

    print("\n--- Menjalankan GET test setelah POST ---")
    res_get_after = requests.get(f"{base_url}/api/data", timeout=5)
    print("Status:", res_get_after.status_code)
    print("Response:", res_get_after.json())
    print("\nServer tetap berjalan di", base_url, "(Tekan Ctrl+C untuk berhenti)\n")


if __name__ == "__main__":
    port = 3031
    url = f"http://127.0.0.1:{port}"
    threading.Thread(target=run_auto_tests, args=(url,), daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")