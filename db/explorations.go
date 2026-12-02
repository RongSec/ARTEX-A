package db

// DeleteExplorationNodesByKind 删除某类节点（goal 重建用：模板/项目目标重新套用时
// 先删旧的再种新的，保证幂等）。关联边随 ON DELETE CASCADE 一起清。
// 返回删除的行数。
func (d *DB) DeleteExplorationNodesByKind(explorationID int64, kind string) (int64, error) {
	if explorationID <= 0 {
		return 0, nil
	}
	res, err := d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`, explorationID, kind)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
