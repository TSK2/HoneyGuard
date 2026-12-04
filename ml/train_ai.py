import pandas as pd
import torch
from sklearn.model_selection import train_test_split
from transformers import DistilBertTokenizer, DistilBertForSequenceClassification, Trainer, TrainingArguments
from datasets import Dataset
from sklearn.metrics import accuracy_score, f1_score

# 1. 데이터 로드 및 병합
print("-> 두 개의 데이터셋을 병합하여 불러오는 중...")
df_original = pd.read_csv('cowrie_commands_labeled.csv')
df_synthetic = pd.read_csv('synthetic_cowrie_commands.csv')

df = pd.concat([df_original, df_synthetic], ignore_index=True)
df = df.dropna(subset=['input'])
df['input'] = df['input'].astype(str)

# 2. Train / Validation 분리
train_df, val_df = train_test_split(df, test_size=0.2, random_state=42)

train_dataset = Dataset.from_pandas(train_df)
val_dataset = Dataset.from_pandas(val_df)

# 3. 토크나이저 로드
model_name = "distilbert-base-uncased"
tokenizer = DistilBertTokenizer.from_pretrained(model_name)

def tokenize_function(examples):
    return tokenizer(examples["input"], padding="max_length", truncation=True, max_length=128)

print("-> 데이터를 AI가 이해할 수 있게 토큰화(Tokenizing) 합니다...")
train_dataset = train_dataset.map(tokenize_function, batched=True)
val_dataset = val_dataset.map(tokenize_function, batched=True)

# 4. AI 모델 로드 (이진 분류)
model = DistilBertForSequenceClassification.from_pretrained(model_name, num_labels=2)

# 5. 평가 지표 설정
def compute_metrics(pred):
    labels = pred.label_ids
    preds = pred.predictions.argmax(-1)
    acc = accuracy_score(labels, preds)
    f1 = f1_score(labels, preds)
    return {"accuracy": acc, "f1": f1}

# 6. 학습 세팅 (logging_dir 파라미터 삭제)
training_args = TrainingArguments(
    output_dir="./results",
    num_train_epochs=5,
    per_device_train_batch_size=16,
    per_device_eval_batch_size=16,
    eval_strategy="epoch",
    save_strategy="epoch",
    learning_rate=2e-5,
    load_best_model_at_end=True
)

# 7. Trainer 생성 및 학습 시작
trainer = Trainer(
    model=model,
    args=training_args,
    train_dataset=train_dataset,
    eval_dataset=val_dataset,
    compute_metrics=compute_metrics,
)

print("\n🚀 [학습 시작] 나만의 보안 AI 모델 파인튜닝을 시작합니다! (RTX 2070 가속 중...)")
trainer.train()

# 8. 최종 완성된 모델 저장
print("\n✅ [학습 완료] 완성된 모델과 토크나이저를 './my_security_model' 폴더에 저장합니다.")
trainer.save_model("./my_security_model")
tokenizer.save_pretrained("./my_security_model")