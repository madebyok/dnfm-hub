-- 新增常用攻略：团武/超武 85 版本贴膜制作顺序一图流

INSERT INTO guides (title, category, tags, summary, content, login_required, pinned, published)
SELECT
  '团武/超武 85 版本贴膜制作顺序一图流',
  '装备养成',
  '85版本,贴膜,团武,超武,花冕,花烬',
  '85 版本防具贴膜（花冕/花烬）提升率对比与 6 周制作顺序一图流：团武通用「追潜能与进度」方案一，超武偏重当下伤害可选「少垫负收益神器」方案二。',
  '![团武/超武85版本贴膜制作顺序一图流](/images/85-tiemo-order.svg)',
  0,
  1,
  1
WHERE NOT EXISTS (SELECT 1 FROM guides WHERE title = '团武/超武 85 版本贴膜制作顺序一图流');
